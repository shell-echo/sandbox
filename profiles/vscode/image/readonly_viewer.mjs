#!/usr/bin/env node
// Dedicated zero-dependency Read-Only File & Code Viewer for VS Code view mode.
// Runs over /run/sandbox-cap/cap.sock strictly as non-root 1000:1000 when
// SANDBOX_ACCESS_MODE=view. Never launches code-server, never upgrades
// WebSockets, never accepts mutating HTTP methods, and strictly confines all
// reads inside the verified read-only /mnt/user-data mount using O_NOFOLLOW +
// O_NONBLOCK + fstat + /proc/self/fd confinement (TOCTOU-resistant).

import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const SOCKET_PATH = process.env.SOCKET_PATH || "/run/sandbox-cap/cap.sock";
const WORKSPACE_ROOT = process.env.WORKSPACE_ROOT || "/mnt/user-data";
const MAX_TREE_ENTRIES = 1000;
const MAX_DIR_SCAN_ENTRIES = 2000;
const MAX_TREE_DEPTH = 12;
const MAX_FILE_BYTES = 1024 * 1024; // 1 MiB
const SKIP_DIR_NAMES = new Set([".git", "node_modules", "__pycache__", ".venv"]);

let ROOT_REAL;
try {
  ROOT_REAL = fs.realpathSync(WORKSPACE_ROOT);
} catch (err) {
  console.error(`failed to resolve workspace root ${WORKSPACE_ROOT}: ${err.message}`);
  process.exit(1);
}

const HAS_PROC_SELF_FD = process.platform === "linux" && fs.existsSync("/proc/self/fd");

function isWithinRoot(candidateReal) {
  return candidateReal === ROOT_REAL || candidateReal.startsWith(ROOT_REAL + path.sep);
}

function normalizeRelativeSegments(relPath) {
  if (typeof relPath !== "string" || relPath.length === 0 || relPath.includes("\0") || relPath.includes("\\")) {
    return null;
  }
  if (relPath.startsWith("/")) {
    return null;
  }
  const rawParts = relPath.split("/");
  const parts = [];
  for (const part of rawParts) {
    if (!part || part === "." || part === ".." || part.includes("\0")) {
      return null;
    }
    parts.push(part);
  }
  if (parts.length === 0) {
    return null;
  }
  return { rel: parts.join("/"), parts };
}

function openConfinedRegularFile(relPath) {
  const norm = normalizeRelativeSegments(relPath);
  if (!norm) {
    return { status: 403, error: "forbidden or invalid path" };
  }

  // Verify no intermediate path segment is a symlink before opening.
  let cur = ROOT_REAL;
  for (let i = 0; i < norm.parts.length - 1; i++) {
    cur = path.join(cur, norm.parts[i]);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        return { status: 404, error: "file not found" };
      }
      return { status: 403, error: "forbidden or unreadable path" };
    }
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      return { status: 403, error: "forbidden path segment" };
    }
  }

  const targetPath = path.join(cur, norm.parts[norm.parts.length - 1]);
  const openFlags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);

  let fd;
  try {
    fd = fs.openSync(targetPath, openFlags);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return { status: 404, error: "file not found" };
    }
    return { status: 403, error: "forbidden or unreadable file" };
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      fs.closeSync(fd);
      return { status: 400, error: "target is not a regular file" };
    }

    // Kernel-authoritative post-open FD confinement on Linux defeats concurrent
    // parent-directory symlink swaps from sibling writable containers.
    if (HAS_PROC_SELF_FD) {
      const openedReal = fs.realpathSync(`/proc/self/fd/${fd}`);
      if (!isWithinRoot(openedReal) || openedReal === ROOT_REAL) {
        fs.closeSync(fd);
        return { status: 403, error: "opened file escaped workspace root" };
      }
    } else {
      const resolvedReal = fs.realpathSync(targetPath);
      if (!isWithinRoot(resolvedReal) || resolvedReal === ROOT_REAL) {
        fs.closeSync(fd);
        return { status: 403, error: "file escaped workspace root" };
      }
    }
    return { status: 200, fd, st, rel: norm.rel };
  } catch {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
    return { status: 403, error: "unable to verify opened file" };
  }
}

function buildTree() {
  let count = 0;
  let scanned = 0;
  let truncated = false;

  function walk(dirPath, relPrefix, depth) {
    if (depth > MAX_TREE_DEPTH || count >= MAX_TREE_ENTRIES || scanned >= MAX_DIR_SCAN_ENTRIES) {
      truncated = true;
      return [];
    }
    const dirFlags =
      fs.constants.O_RDONLY |
      (fs.constants.O_DIRECTORY || 0) |
      (fs.constants.O_NOFOLLOW || 0);
    let dirFd;
    try {
      dirFd = fs.openSync(dirPath, dirFlags);
    } catch {
      return [];
    }

    let dir;
    const rawItems = [];
    try {
      const st = fs.fstatSync(dirFd);
      if (!st.isDirectory()) {
        return [];
      }
      const statBase = HAS_PROC_SELF_FD ? `/proc/self/fd/${dirFd}` : dirPath;
      if (HAS_PROC_SELF_FD) {
        const openedReal = fs.realpathSync(statBase);
        if (!isWithinRoot(openedReal)) {
          return [];
        }
        dir = fs.opendirSync(statBase);
      } else {
        const resolvedReal = fs.realpathSync(dirPath);
        if (!isWithinRoot(resolvedReal)) {
          return [];
        }
        dir = fs.opendirSync(dirPath);
      }

      while (true) {
        if (scanned >= MAX_DIR_SCAN_ENTRIES) {
          truncated = true;
          break;
        }
        const dirent = dir.readSync();
        if (!dirent) {
          break;
        }
        scanned += 1;
        if (dirent.name === "." || dirent.name === "..") {
          continue;
        }
        const statTarget = path.join(statBase, dirent.name);
        const childPath = path.join(dirPath, dirent.name);
        let lst;
        try {
          lst = fs.lstatSync(statTarget);
        } catch {
          continue;
        }
        // Never follow symlinks during tree walk to prevent escapes or loops.
        if (lst.isSymbolicLink()) {
          continue;
        }
        if (lst.isDirectory()) {
          rawItems.push({ name: dirent.name, childPath, isDir: true, size: 0 });
        } else if (lst.isFile()) {
          rawItems.push({ name: dirent.name, childPath, isDir: false, size: lst.size });
        }
      }
    } catch {
      return [];
    } finally {
      if (dir) {
        try {
          dir.closeSync();
        } catch {
          // ignore close error
        }
      }
      try {
        fs.closeSync(dirFd);
      } catch {
        // ignore close error
      }
    }

    rawItems.sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

    const nodes = [];
    for (const item of rawItems) {
      if (count >= MAX_TREE_ENTRIES) {
        truncated = true;
        break;
      }
      const childRel = relPrefix ? `${relPrefix}/${item.name}` : item.name;
      count += 1;
      if (item.isDir) {
        const skipped = SKIP_DIR_NAMES.has(item.name);
        nodes.push({
          name: item.name,
          path: childRel,
          type: "dir",
          children: skipped ? [] : walk(item.childPath, childRel, depth + 1),
          skipped,
        });
      } else {
        nodes.push({
          name: item.name,
          path: childRel,
          type: "file",
          size: item.size,
        });
      }
    }
    return nodes;
  }

  // Evaluate walk() BEFORE constructing the response object so `truncated`
  // reflects the final traversal state accurately.
  const entries = walk(ROOT_REAL, "", 0);
  return {
    root: WORKSPACE_ROOT,
    mode: "view",
    truncated,
    entries,
  };
}

function detectLanguage(relPath) {
  const ext = path.extname(relPath).toLowerCase();
  const map = {
    ".go": "Go",
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TSX",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".json": "JSON",
    ".md": "Markdown",
    ".toml": "TOML",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".sh": "Shell",
    ".bash": "Shell",
    ".html": "HTML",
    ".css": "CSS",
    ".sql": "SQL",
    ".rs": "Rust",
    ".c": "C",
    ".h": "C/C++",
    ".cpp": "C++",
    ".txt": "Plain Text",
  };
  return map[ext] || "Text";
}

function readSafeFile(relPath) {
  const opened = openConfinedRegularFile(relPath);
  if (opened.status !== 200) {
    return { status: opened.status, body: { error: opened.error } };
  }

  const { fd, st, rel } = opened;
  const readLen = Math.min(st.size, MAX_FILE_BYTES);
  const buf = Buffer.alloc(readLen);
  let totalRead = 0;
  try {
    while (totalRead < readLen) {
      const n = fs.readSync(fd, buf, totalRead, readLen - totalRead, totalRead);
      if (n <= 0) break;
      totalRead += n;
    }
  } catch {
    return { status: 403, body: { error: "unable to read file" } };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
  }

  const slice = buf.subarray(0, totalRead);
  const probeLen = Math.min(slice.length, 8192);
  let isBinary = false;
  for (let i = 0; i < probeLen; i++) {
    if (slice[i] === 0) {
      isBinary = true;
      break;
    }
  }

  return {
    status: 200,
    body: {
      path: rel,
      size: st.size,
      truncated: st.size > MAX_FILE_BYTES,
      binary: isBinary,
      language: detectLanguage(rel),
      content: isBinary ? "" : slice.toString("utf8"),
    },
  };
}

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>VS Code Read-Only Viewer · Sandbox</title>
<style>
  :root {
    --bg: #1e1e1e;
    --sidebar: #252526;
    --tabbar: #252526;
    --tab-active: #1e1e1e;
    --border: #2d2d2d;
    --text: #cccccc;
    --muted: #8b949e;
    --accent: #007acc;
    --amber: #fcd34d;
    --amber-bg: rgba(245, 158, 11, 0.14);
    --amber-border: rgba(245, 158, 11, 0.45);
    --hover: #2a2d2e;
    --selected: #094771;
    --gutter: #6e7681;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; font-size: 13px; overflow: hidden; }
  .shell { display: grid; grid-template-rows: 34px 1fr 24px; height: 100vh; }
  .topbar { display: flex; align-items: center; justify-content: space-between; padding: 0 12px; background: #181818; border-bottom: 1px solid var(--border); gap: 10px; }
  .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; color: #e6edf3; }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; background: var(--amber-bg); color: var(--amber); border: 1px solid var(--amber-border); }
  .controls { display: flex; align-items: center; gap: 8px; }
  .btn { background: #2d2d2d; color: #e6edf3; border: 1px solid #3c3c3c; border-radius: 4px; padding: 4px 10px; font-size: 12px; cursor: pointer; }
  .btn:hover { background: #383838; }
  .workspace { display: grid; grid-template-columns: 270px 1fr; min-height: 0; }
  .sidebar { background: var(--sidebar); border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
  .sidebar-header { padding: 8px 10px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; color: var(--muted); text-transform: uppercase; display: flex; justify-content: space-between; align-items: center; }
  .filter-wrap { padding: 0 8px 8px; }
  .filter { width: 100%; background: #3c3c3c; color: #f0f0f0; border: 1px solid #4c4c4c; border-radius: 3px; padding: 5px 8px; font-size: 12px; outline: none; }
  .filter:focus { border-color: var(--accent); }
  .tree { flex: 1; overflow: auto; padding-bottom: 12px; }
  .row { display: flex; align-items: center; gap: 6px; padding: 4px 10px; cursor: pointer; user-select: none; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .row:hover { background: var(--hover); }
  .row.active { background: var(--selected); color: #ffffff; }
  .row .icon { width: 14px; text-align: center; color: var(--muted); flex: none; }
  .main { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
  .tabs { display: flex; align-items: center; background: var(--tabbar); border-bottom: 1px solid var(--border); overflow-x: auto; min-height: 34px; }
  .tab { display: inline-flex; align-items: center; gap: 8px; padding: 7px 12px; border-right: 1px solid var(--border); cursor: pointer; color: var(--muted); white-space: nowrap; font-size: 12px; }
  .tab.active { background: var(--tab-active); color: #ffffff; border-top: 2px solid var(--accent); }
  .tab .close { opacity: 0.6; font-weight: 700; }
  .tab .close:hover { opacity: 1; }
  .breadcrumb { padding: 5px 14px; font-size: 12px; color: var(--muted); background: var(--bg); border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 10px; }
  .viewer { flex: 1; overflow: auto; padding: 10px 0; font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12.5px; line-height: 1.55; }
  .empty { padding: 36px 28px; color: var(--muted); line-height: 1.7; max-width: 620px; }
  .empty h2 { color: #e6edf3; font-size: 16px; margin: 0 0 8px; }
  .notice { padding: 8px 14px; margin: 8px 14px; border-radius: 4px; background: var(--amber-bg); color: var(--amber); border: 1px solid var(--amber-border); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; font-size: 12px; }
  .code-table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  .code-table td { vertical-align: top; padding: 0; }
  .ln { width: 54px; padding: 0 12px 0 8px !important; text-align: right; color: var(--gutter); user-select: none; border-right: 1px solid #262626; }
  .lc { padding: 0 16px 0 14px !important; white-space: pre; overflow-x: visible; color: #d4d4d4; }
  .statusbar { display: flex; align-items: center; justify-content: space-between; padding: 0 12px; background: #007acc; color: #ffffff; font-size: 11.5px; }
  .statusbar.ro { background: #3b2f13; color: #fde68a; border-top: 1px solid var(--amber-border); }
  .status-group { display: flex; align-items: center; gap: 14px; }
</style>
</head>
<body>
<div class="shell">
  <div class="topbar">
    <div class="brand">
      <span>VS Code Workspace</span>
      <span class="pill">READ-ONLY VIEW</span>
    </div>
    <div class="controls">
      <button class="btn" id="copyBtn" type="button" disabled>Copy File</button>
      <button class="btn" id="refreshBtn" type="button">Refresh Tree</button>
    </div>
  </div>
  <div class="workspace">
    <aside class="sidebar">
      <div class="sidebar-header">
        <span>Explorer · /mnt/user-data</span>
        <span id="treeCount"></span>
      </div>
      <div class="filter-wrap">
        <input class="filter" id="filterInput" type="search" placeholder="Filter files..." autocomplete="off" />
      </div>
      <div class="tree" id="tree"></div>
    </aside>
    <main class="main">
      <div class="tabs" id="tabs"></div>
      <div class="breadcrumb">
        <span id="crumb">Select a file from Explorer</span>
        <span id="fileMeta"></span>
      </div>
      <div class="viewer" id="viewer">
        <div class="empty">
          <h2>Read-Only Workspace Viewer</h2>
          <p>This slot is running in isolated <strong>view</strong> mode: the workspace is mounted read-only (<code>/mnt/user-data</code>), WebSockets and mutating HTTP methods are blocked at the Gateway, and no shell or terminal server is started.</p>
          <p>Choose any file on the left to inspect its contents.</p>
        </div>
      </div>
    </main>
  </div>
  <div class="statusbar ro">
    <div class="status-group">
      <span>ACCESS: VIEW (READ-ONLY · NO TERMINAL · NO WRITES)</span>
      <span id="rootPath">/mnt/user-data (RO)</span>
    </div>
    <div class="status-group">
      <span id="langLabel">Plain Text</span>
      <span id="linesLabel">0 lines</span>
    </div>
  </div>
</div>
<script>
(() => {
  const MAX_RENDER_LINES = 5000;
  const treeEl = document.getElementById("tree");
  const tabsEl = document.getElementById("tabs");
  const viewerEl = document.getElementById("viewer");
  const crumbEl = document.getElementById("crumb");
  const fileMetaEl = document.getElementById("fileMeta");
  const langLabel = document.getElementById("langLabel");
  const linesLabel = document.getElementById("linesLabel");
  const treeCount = document.getElementById("treeCount");
  const filterInput = document.getElementById("filterInput");
  const refreshBtn = document.getElementById("refreshBtn");
  const copyBtn = document.getElementById("copyBtn");

  let treeData = [];
  let openTabs = [];
  let activePath = null;
  let activeContent = "";
  let openSeq = 0;
  const collapsed = new Set();

  function flattenFiles(nodes, out = []) {
    for (const n of nodes) {
      if (n.type === "file") out.push(n);
      else if (n.children) flattenFiles(n.children, out);
    }
    return out;
  }

  function renderTree() {
    const q = filterInput.value.trim().toLowerCase();
    treeEl.textContent = "";
    const frag = document.createDocumentFragment();
    if (q) {
      const matches = flattenFiles(treeData).filter((f) => f.path.toLowerCase().includes(q));
      if (!matches.length) {
        const empty = document.createElement("div");
        empty.className = "row";
        empty.style.color = "#8b949e";
        empty.textContent = "No matching files";
        frag.appendChild(empty);
        treeEl.appendChild(frag);
        return;
      }
      for (const f of matches) {
        const row = document.createElement("div");
        row.className = "row" + (f.path === activePath ? " active" : "");
        row.style.paddingLeft = "12px";
        row.textContent = f.path;
        row.onclick = () => openFile(f.path);
        frag.appendChild(row);
      }
      treeEl.appendChild(frag);
      return;
    }

    function renderNodes(nodes, depth) {
      for (const n of nodes) {
        const row = document.createElement("div");
        row.className = "row" + (n.path === activePath ? " active" : "");
        row.style.paddingLeft = (10 + depth * 14) + "px";
        const icon = document.createElement("span");
        icon.className = "icon";
        if (n.type === "dir") {
          icon.textContent = collapsed.has(n.path) ? "▸" : "▾";
        } else {
          icon.textContent = "•";
        }
        const label = document.createElement("span");
        label.textContent = n.name + (n.skipped ? " (collapsed)" : "");
        row.appendChild(icon);
        row.appendChild(label);
        if (n.type === "dir") {
          row.onclick = () => {
            if (collapsed.has(n.path)) collapsed.delete(n.path);
            else collapsed.add(n.path);
            renderTree();
          };
          frag.appendChild(row);
          if (!collapsed.has(n.path) && n.children && n.children.length) {
            renderNodes(n.children, depth + 1);
          }
        } else {
          row.onclick = () => openFile(n.path);
          frag.appendChild(row);
        }
      }
    }
    renderNodes(treeData, 0);
    treeEl.appendChild(frag);
  }

  function renderTabs() {
    tabsEl.textContent = "";
    for (const p of openTabs) {
      const tab = document.createElement("div");
      tab.className = "tab" + (p === activePath ? " active" : "");
      const name = document.createElement("span");
      name.textContent = p.split("/").pop();
      name.title = p;
      const close = document.createElement("span");
      close.className = "close";
      close.textContent = "×";
      close.onclick = (e) => {
        e.stopPropagation();
        openTabs = openTabs.filter((x) => x !== p);
        if (activePath === p) {
          activePath = openTabs[openTabs.length - 1] || null;
          if (activePath) openFile(activePath);
          else showEmpty();
        }
        renderTabs();
        renderTree();
      };
      tab.onclick = () => openFile(p);
      tab.appendChild(name);
      tab.appendChild(close);
      tabsEl.appendChild(tab);
    }
  }

  function showEmpty() {
    openSeq += 1;
    activeContent = "";
    copyBtn.disabled = true;
    crumbEl.textContent = "Select a file from Explorer";
    fileMetaEl.textContent = "";
    langLabel.textContent = "Plain Text";
    linesLabel.textContent = "0 lines";
    viewerEl.innerHTML = '<div class="empty"><h2>Read-Only Workspace Viewer</h2><p>Select a file from the left tree to inspect it.</p></div>';
  }

  async function openFile(relPath) {
    const seq = ++openSeq;
    activePath = relPath;
    activeContent = "";
    copyBtn.disabled = true;
    if (!openTabs.includes(relPath)) openTabs.push(relPath);
    renderTabs();
    renderTree();
    crumbEl.textContent = "/mnt/user-data/" + relPath;
    fileMetaEl.textContent = "Loading...";
    try {
      const res = await fetch("/api/file?path=" + encodeURIComponent(relPath));
      const data = await res.json();
      if (seq !== openSeq || activePath !== relPath) {
        return;
      }
      if (!res.ok) {
        activeContent = "";
        copyBtn.disabled = true;
        fileMetaEl.textContent = "Error " + res.status;
        viewerEl.innerHTML = "";
        const errBox = document.createElement("div");
        errBox.className = "empty";
        errBox.textContent = data.error || "Unable to open file";
        viewerEl.appendChild(errBox);
        return;
      }
      langLabel.textContent = data.language || "Text";
      fileMetaEl.textContent = data.size + " bytes" + (data.truncated ? " (truncated at 1 MiB)" : "");
      if (data.binary) {
        activeContent = "";
        copyBtn.disabled = true;
        linesLabel.textContent = "binary";
        viewerEl.innerHTML = '<div class="empty"><h2>Binary File</h2><p>Binary content preview is disabled in read-only text viewer.</p></div>';
        return;
      }
      activeContent = data.content || "";
      copyBtn.disabled = false;
      const lines = activeContent.split("\\n");
      const renderCount = Math.min(lines.length, MAX_RENDER_LINES);
      linesLabel.textContent = lines.length + " lines" + (lines.length > MAX_RENDER_LINES ? " (showing first " + MAX_RENDER_LINES + ")" : "");
      const table = document.createElement("table");
      table.className = "code-table";
      const tbody = document.createElement("tbody");
      const frag = document.createDocumentFragment();
      for (let i = 0; i < renderCount; i++) {
        const tr = document.createElement("tr");
        const tdNum = document.createElement("td");
        tdNum.className = "ln";
        tdNum.textContent = String(i + 1);
        const tdCode = document.createElement("td");
        tdCode.className = "lc";
        tdCode.textContent = lines[i];
        tr.appendChild(tdNum);
        tr.appendChild(tdCode);
        frag.appendChild(tr);
      }
      tbody.appendChild(frag);
      table.appendChild(tbody);
      viewerEl.innerHTML = "";
      if (lines.length > MAX_RENDER_LINES) {
        const notice = document.createElement("div");
        notice.className = "notice";
        notice.textContent = "Display capped at " + MAX_RENDER_LINES + " lines for browser responsiveness (" + lines.length + " total lines loaded).";
        viewerEl.appendChild(notice);
      }
      viewerEl.appendChild(table);
    } catch (err) {
      if (seq !== openSeq || activePath !== relPath) {
        return;
      }
      fileMetaEl.textContent = "Network error";
      viewerEl.innerHTML = "";
      const errBox = document.createElement("div");
      errBox.className = "empty";
      errBox.textContent = String(err);
      viewerEl.appendChild(errBox);
    }
  }

  async function loadTree() {
    const res = await fetch("/api/tree");
    const data = await res.json();
    treeData = data.entries || [];
    const files = flattenFiles(treeData);
    treeCount.textContent = files.length + (data.truncated ? "+" : "");
    renderTree();
    if (!activePath && files.length > 0) {
      openFile(files[0].path);
    }
  }

  filterInput.addEventListener("input", renderTree);
  refreshBtn.addEventListener("click", () => {
    loadTree();
    if (activePath) openFile(activePath);
  });
  copyBtn.addEventListener("click", async () => {
    if (!activeContent || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(activeContent);
      copyBtn.textContent = "Copied";
      setTimeout(() => { copyBtn.textContent = "Copy File"; }, 1200);
    } catch {
      // ignore clipboard errors
    }
  });

  loadTree().catch((err) => {
    viewerEl.innerHTML = "";
    const box = document.createElement("div");
    box.className = "empty";
    box.textContent = "Failed to load workspace tree: " + err;
    viewerEl.appendChild(box);
  });
})();
</script>
</body>
</html>
`;

function sendJSON(res, status, obj, isHead) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(payload.length),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(isHead ? undefined : payload);
}

function sendHTML(res, status, html, isHead) {
  const payload = Buffer.from(html, "utf8");
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": String(payload.length),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy":
      "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'self'",
  });
  res.end(isHead ? undefined : payload);
}

const server = http.createServer((req, res) => {
  if (req.headers.upgrade) {
    sendJSON(res, 403, { error: "websocket upgrades are forbidden in view mode" }, false);
    return;
  }
  const method = (req.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    res.setHeader("Allow", "GET, HEAD");
    sendJSON(res, 405, { error: "method not allowed in read-only view mode" }, false);
    return;
  }
  const isHead = method === "HEAD";
  const rawURL = req.url || "/";
  if (!rawURL.startsWith("/") || rawURL.startsWith("//") || rawURL.includes("\\")) {
    sendJSON(res, 400, { error: "malformed request url" }, isHead);
    return;
  }
  let parsed;
  try {
    parsed = new URL(rawURL, "http://localhost");
  } catch {
    sendJSON(res, 400, { error: "malformed request url" }, isHead);
    return;
  }
  const pathname = parsed.pathname;

  if (pathname === "/api/health") {
    sendJSON(res, 200, { status: "ok", mode: "view" }, isHead);
    return;
  }
  if (pathname === "/api/tree") {
    sendJSON(res, 200, buildTree(), isHead);
    return;
  }
  if (pathname === "/api/file") {
    const rel = parsed.searchParams.get("path") || "";
    const result = readSafeFile(rel);
    sendJSON(res, result.status, result.body, isHead);
    return;
  }
  if (pathname === "/" || pathname === "/index.html") {
    sendHTML(res, 200, INDEX_HTML, isHead);
    return;
  }
  sendJSON(res, 404, { error: "not found" }, isHead);
});

server.on("upgrade", (_req, socket) => {
  socket.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  socket.destroy();
});

try {
  fs.rmSync(SOCKET_PATH, { force: true });
} catch {
  // ignore
}

process.umask(0o007);
server.listen(SOCKET_PATH, () => {
  try {
    fs.chmodSync(SOCKET_PATH, 0o660);
  } catch (err) {
    console.error(`failed to chmod ${SOCKET_PATH}: ${err.message}`);
    process.exit(1);
  }
});

function shutdown() {
  server.close(() => {
    try {
      fs.rmSync(SOCKET_PATH, { force: true });
    } catch {
      // ignore
    }
    process.exit(0);
  });
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
