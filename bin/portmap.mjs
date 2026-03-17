#!/usr/bin/env node

// src/index.js
import React2 from "react";
import { render } from "ink";

// src/ui.jsx
import React, { useState, useEffect, useCallback, useRef } from "react";
import { Box, Text, useInput, useApp } from "ink";
import chalk from "chalk";

// src/scanner.js
import { execSync } from "child_process";
import si from "systeminformation";
var platform = process.platform;
function parseLinux() {
  try {
    const out = execSync("ss -tlnp 2>/dev/null", { encoding: "utf8", timeout: 5e3 });
    const rows = [];
    for (const line of out.split("\n").slice(1)) {
      if (!line.trim()) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 5) continue;
      const localAddr = parts[3];
      const colonIdx = localAddr.lastIndexOf(":");
      if (colonIdx === -1) continue;
      const port = parseInt(localAddr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;
      let pid = null;
      let name = "unknown";
      const procPart = parts.slice(5).join(" ");
      const pidMatch = procPart.match(/pid=(\d+)/);
      const nameMatch = procPart.match(/users:\(\("?([^",)]+)/);
      if (pidMatch) pid = parseInt(pidMatch[1], 10);
      if (nameMatch) name = nameMatch[1];
      rows.push({ port, pid, name, status: "LISTEN", proto: "tcp" });
    }
    return rows;
  } catch {
    return [];
  }
}
function parseMac() {
  try {
    const out = execSync("lsof -iTCP -sTCP:LISTEN -nP 2>/dev/null", {
      encoding: "utf8",
      timeout: 5e3
    });
    const rows = [];
    for (const line of out.split("\n").slice(1)) {
      if (!line.trim()) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 9) continue;
      const name = parts[0];
      const pid = parseInt(parts[1], 10);
      const addr = parts[8];
      const colonIdx = addr.lastIndexOf(":");
      if (colonIdx === -1) continue;
      const port = parseInt(addr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;
      rows.push({ port, pid, name, status: "LISTEN", proto: "tcp" });
    }
    return rows;
  } catch {
    return [];
  }
}
function parseWindows() {
  try {
    const out = execSync(
      "netstat -ano 2>nul",
      { encoding: "utf8", timeout: 5e3 }
    );
    const pidNameMap = getWindowsProcessNames();
    const rows = [];
    const seen = /* @__PURE__ */ new Set();
    for (const line of out.split("\n")) {
      if (!line.includes("LISTENING")) continue;
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;
      const localAddr = parts[1];
      const colonIdx = localAddr.lastIndexOf(":");
      if (colonIdx === -1) continue;
      const port = parseInt(localAddr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;
      const pid = parseInt(parts[4], 10);
      if (seen.has(port)) continue;
      seen.add(port);
      const name = pidNameMap[pid] || "unknown";
      rows.push({ port, pid, name, status: "LISTEN", proto: "tcp" });
    }
    return rows;
  } catch {
    return [];
  }
}
function getWindowsProcessNames() {
  try {
    const out = execSync("tasklist /fo csv /nh 2>nul", { encoding: "utf8", timeout: 5e3 });
    const map = {};
    for (const line of out.split("\n")) {
      const m = line.match(/"([^"]+)","(\d+)"/);
      if (m) {
        map[parseInt(m[2], 10)] = m[1].replace(/\.exe$/i, "");
      }
    }
    return map;
  } catch {
    return {};
  }
}
async function scanPorts() {
  let rows = [];
  if (platform === "linux") {
    rows = parseLinux();
  } else if (platform === "darwin") {
    rows = parseMac();
  } else if (platform === "win32") {
    rows = parseWindows();
  }
  let connCounts = {};
  try {
    const conns = await si.networkConnections();
    for (const c of conns) {
      if (c.state === "LISTEN" || c.state === "listen") continue;
      const p = parseInt(c.localPort, 10);
      if (!isNaN(p)) connCounts[p] = (connCounts[p] || 0) + 1;
    }
  } catch {
  }
  return rows.sort((a, b) => a.port - b.port).map((r) => ({ ...r, connections: connCounts[r.port] || 0 }));
}
function killPort(pid) {
  try {
    if (platform === "win32") {
      execSync(`taskkill /PID ${pid} /F 2>nul`, { timeout: 3e3 });
    } else {
      execSync(`kill -9 ${pid} 2>/dev/null`, { timeout: 3e3 });
    }
    return true;
  } catch {
    return false;
  }
}

// src/sparkline.js
var BRAILLE = ["\u2581", "\u2582", "\u2583", "\u2584", "\u2585", "\u2586", "\u2587", "\u2588"];
function sparkline(values, width = 10) {
  if (!values || values.length === 0) {
    return "\u2581".repeat(width);
  }
  const padded = values.length >= width ? values.slice(-width) : [...Array(width - values.length).fill(0), ...values];
  const max = Math.max(...padded, 1);
  return padded.map((v) => BRAILLE[Math.min(BRAILLE.length - 1, Math.floor(v / max * (BRAILLE.length - 1)))]).join("");
}
function updateHistory(historyMap, port, delta) {
  if (!historyMap.has(port)) {
    historyMap.set(port, Array(10).fill(0));
  }
  const arr = historyMap.get(port);
  arr.push(delta);
  if (arr.length > 10) arr.shift();
  return arr;
}

// src/ui.jsx
var REFRESH_MS = 1500;
var SUSPICIOUS = /* @__PURE__ */ new Set([
  "unknown",
  "",
  "nc",
  "ncat",
  "netcat",
  "nmap"
]);
function classify(name) {
  if (!name || name === "unknown") return "suspicious";
  if (SUSPICIOUS.has(name.toLowerCase())) return "suspicious";
  return "normal";
}
function portColor(row) {
  const cls = classify(row.name);
  if (cls === "suspicious") return "red";
  if (row.connections > 0) return "green";
  return "gray";
}
function pad(str, len) {
  const s = String(str);
  return s.length >= len ? s.slice(0, len) : s + " ".repeat(len - s.length);
}
var COL_PORT = 7;
var COL_PID = 8;
var COL_PROC = 20;
var COL_STATUS = 9;
var COL_TRAFFIC = 12;
function Row({ row, selected, traffic }) {
  const color = portColor(row);
  const spark = sparkline(traffic, 10);
  const isSelected = selected;
  const portStr = pad(row.port, COL_PORT);
  const pidStr = pad(row.pid ?? "-", COL_PID);
  const procStr = pad(row.name, COL_PROC);
  const statusStr = pad(row.status, COL_STATUS);
  const trafficStr = pad(spark, COL_TRAFFIC);
  const bg = isSelected ? chalk.bgBlue : (s) => s;
  const colorFn = color === "green" ? chalk.green : color === "red" ? chalk.red : chalk.dim;
  const line = bg(colorFn(
    `${portStr}${pidStr}${procStr}${statusStr}${trafficStr}`
  ));
  return /* @__PURE__ */ React.createElement(Text, null, line);
}
function Header() {
  const portStr = pad("PORT", COL_PORT);
  const pidStr = pad("PID", COL_PID);
  const procStr = pad("PROCESS", COL_PROC);
  const statusStr = pad("STATUS", COL_STATUS);
  const trafficStr = pad("TRAFFIC", COL_TRAFFIC);
  return /* @__PURE__ */ React.createElement(Text, { bold: true }, chalk.bold.cyan(`${portStr}${pidStr}${procStr}${statusStr}${trafficStr}`));
}
function App() {
  const { exit } = useApp();
  const [rows, setRows] = useState([]);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState(0);
  const [mode, setMode] = useState("normal");
  const [status, setStatus] = useState("");
  const historyRef = useRef(/* @__PURE__ */ new Map());
  const prevCountRef = useRef(/* @__PURE__ */ new Map());
  const refresh = useCallback(async () => {
    try {
      const data = await scanPorts();
      const history = historyRef.current;
      const prev = prevCountRef.current;
      for (const r of data) {
        const prevConn = prev.get(r.port) ?? r.connections;
        const delta = Math.max(0, r.connections - prevConn);
        updateHistory(history, r.port, delta);
        prev.set(r.port, r.connections);
      }
      setRows(data);
    } catch (e) {
      setStatus(`Scan error: ${e.message}`);
    }
  }, []);
  useEffect(() => {
    refresh();
    const id = setInterval(refresh, REFRESH_MS);
    return () => clearInterval(id);
  }, [refresh]);
  const filtered = rows.filter((r) => {
    if (!filter) return true;
    const f = filter.toLowerCase();
    return String(r.port).includes(f) || r.name.toLowerCase().includes(f);
  });
  const safeSelected = Math.min(selected, Math.max(0, filtered.length - 1));
  useInput((input, key) => {
    if (mode === "filter") {
      if (key.escape) {
        setMode("normal");
        setFilter("");
      } else if (key.return) {
        setMode("normal");
      } else if (key.backspace || key.delete) {
        setFilter((f) => f.slice(0, -1));
      } else if (input && !key.ctrl && !key.meta) {
        setFilter((f) => f + input);
      }
      return;
    }
    if (mode === "confirm") {
      if (input === "y" || input === "Y") {
        const target = filtered[safeSelected];
        if (target) {
          const ok = killPort(target.pid);
          setStatus(ok ? `Killed PID ${target.pid} (port ${target.port})` : `Failed to kill PID ${target.pid}`);
        }
        setMode("normal");
      } else {
        setStatus("Kill cancelled");
        setMode("normal");
      }
      return;
    }
    if (key.upArrow) {
      setSelected((s) => Math.max(0, s - 1));
    } else if (key.downArrow) {
      setSelected((s) => Math.min(filtered.length - 1, s + 1));
    } else if (input === "k" || input === "K") {
      const target = filtered[safeSelected];
      if (target) {
        setStatus(`Kill port ${target.port} (PID ${target.pid})? [y/N]`);
        setMode("confirm");
      }
    } else if (input === "/") {
      setMode("filter");
      setFilter("");
    } else if (key.escape || input === "q") {
      exit();
    } else if (key.return && filter === "" && mode === "normal") {
      setMode("filter");
    }
  });
  const modeLabel = mode === "filter" ? chalk.yellow(`Filter: ${filter}\u2588`) : mode === "confirm" ? chalk.red(status) : filter ? chalk.yellow(`Filter: ${filter}  [ESC to clear, / to edit]`) : chalk.dim("/ filter  \u2191\u2193 navigate  K kill  Q quit");
  return /* @__PURE__ */ React.createElement(Box, { flexDirection: "column", paddingX: 1 }, /* @__PURE__ */ React.createElement(Box, { marginBottom: 1 }, /* @__PURE__ */ React.createElement(Text, { bold: true }, chalk.bold.white("portmap"), " ", chalk.dim("\u2500 live port dashboard"))), /* @__PURE__ */ React.createElement(Header, null), /* @__PURE__ */ React.createElement(Text, null, chalk.dim("\u2500".repeat(COL_PORT + COL_PID + COL_PROC + COL_STATUS + COL_TRAFFIC))), filtered.length === 0 ? /* @__PURE__ */ React.createElement(Text, null, chalk.dim("No listening ports found")) : filtered.map((r, i) => /* @__PURE__ */ React.createElement(
    Row,
    {
      key: `${r.port}-${r.pid}`,
      row: r,
      selected: i === safeSelected,
      traffic: historyRef.current.get(r.port) || Array(10).fill(0)
    }
  )), /* @__PURE__ */ React.createElement(Text, null, chalk.dim("\u2500".repeat(COL_PORT + COL_PID + COL_PROC + COL_STATUS + COL_TRAFFIC))), /* @__PURE__ */ React.createElement(Box, { marginTop: 0 }, /* @__PURE__ */ React.createElement(Text, null, modeLabel)), status && mode === "normal" && /* @__PURE__ */ React.createElement(Text, null, chalk.greenBright(status)));
}

// src/index.js
render(/* @__PURE__ */ React2.createElement(App, null), { exitOnCtrlC: true });
