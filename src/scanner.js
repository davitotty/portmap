import { execSync } from 'child_process';
import si from 'systeminformation';

const platform = process.platform;

function parseLinux() {
  try {
    // ss -tlnp gives TCP listening with process info
    const out = execSync('ss -tlnp 2>/dev/null', { encoding: 'utf8', timeout: 5000 });
    const rows = [];
    for (const line of out.split('\n').slice(1)) {
      if (!line.trim()) continue;
      // State  Recv-Q Send-Q Local Address:Port  Peer Address:Port  Process
      const parts = line.split(/\s+/);
      if (parts.length < 5) continue;
      const localAddr = parts[3];
      const colonIdx = localAddr.lastIndexOf(':');
      if (colonIdx === -1) continue;
      const port = parseInt(localAddr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;

      let pid = null;
      let name = 'unknown';
      const procPart = parts.slice(5).join(' ');
      const pidMatch = procPart.match(/pid=(\d+)/);
      const nameMatch = procPart.match(/users:\(\("?([^",)]+)/);
      if (pidMatch) pid = parseInt(pidMatch[1], 10);
      if (nameMatch) name = nameMatch[1];

      rows.push({ port, pid, name, status: 'LISTEN', proto: 'tcp' });
    }
    return rows;
  } catch {
    return [];
  }
}

function parseMac() {
  try {
    const out = execSync('lsof -iTCP -sTCP:LISTEN -nP 2>/dev/null', {
      encoding: 'utf8',
      timeout: 5000,
    });
    const rows = [];
    for (const line of out.split('\n').slice(1)) {
      if (!line.trim()) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 9) continue;
      const name = parts[0];
      const pid = parseInt(parts[1], 10);
      const addr = parts[8];
      const colonIdx = addr.lastIndexOf(':');
      if (colonIdx === -1) continue;
      const port = parseInt(addr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;
      rows.push({ port, pid, name, status: 'LISTEN', proto: 'tcp' });
    }
    return rows;
  } catch {
    return [];
  }
}

function parseWindows() {
  try {
    const out = execSync(
      'netstat -ano 2>nul',
      { encoding: 'utf8', timeout: 5000 }
    );
    const pidNameMap = getWindowsProcessNames();
    const rows = [];
    const seen = new Set();
    for (const line of out.split('\n')) {
      if (!line.includes('LISTENING')) continue;
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;
      const localAddr = parts[1];
      const colonIdx = localAddr.lastIndexOf(':');
      if (colonIdx === -1) continue;
      const port = parseInt(localAddr.slice(colonIdx + 1), 10);
      if (isNaN(port)) continue;
      const pid = parseInt(parts[4], 10);
      if (seen.has(port)) continue;
      seen.add(port);
      const name = pidNameMap[pid] || 'unknown';
      rows.push({ port, pid, name, status: 'LISTEN', proto: 'tcp' });
    }
    return rows;
  } catch {
    return [];
  }
}

function getWindowsProcessNames() {
  try {
    const out = execSync('tasklist /fo csv /nh 2>nul', { encoding: 'utf8', timeout: 5000 });
    const map = {};
    for (const line of out.split('\n')) {
      const m = line.match(/"([^"]+)","(\d+)"/);
      if (m) {
        map[parseInt(m[2], 10)] = m[1].replace(/\.exe$/i, '');
      }
    }
    return map;
  } catch {
    return {};
  }
}

export async function scanPorts() {
  let rows = [];

  if (platform === 'linux') {
    rows = parseLinux();
  } else if (platform === 'darwin') {
    rows = parseMac();
  } else if (platform === 'win32') {
    rows = parseWindows();
  }

  // Enrich with systeminformation for connection counts
  let connCounts = {};
  try {
    const conns = await si.networkConnections();
    for (const c of conns) {
      if (c.state === 'LISTEN' || c.state === 'listen') continue;
      const p = parseInt(c.localPort, 10);
      if (!isNaN(p)) connCounts[p] = (connCounts[p] || 0) + 1;
    }
  } catch {
    // systeminformation may fail in some envs; continue without it
  }

  return rows
    .sort((a, b) => a.port - b.port)
    .map(r => ({ ...r, connections: connCounts[r.port] || 0 }));
}

export function killPort(pid) {
  try {
    if (platform === 'win32') {
      execSync(`taskkill /PID ${pid} /F 2>nul`, { timeout: 3000 });
    } else {
      execSync(`kill -9 ${pid} 2>/dev/null`, { timeout: 3000 });
    }
    return true;
  } catch {
    return false;
  }
}
