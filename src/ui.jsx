import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Box, Text, useInput, useApp } from 'ink';
import chalk from 'chalk';
import { scanPorts, killPort } from './scanner.js';
import { sparkline, updateHistory } from './sparkline.js';

const REFRESH_MS = 1500;

const SUSPICIOUS = new Set([
  'unknown', '', 'nc', 'ncat', 'netcat', 'nmap',
]);

function classify(name) {
  if (!name || name === 'unknown') return 'suspicious';
  if (SUSPICIOUS.has(name.toLowerCase())) return 'suspicious';
  return 'normal';
}

function portColor(row) {
  const cls = classify(row.name);
  if (cls === 'suspicious') return 'red';
  if (row.connections > 0) return 'green';
  return 'gray';
}

function pad(str, len) {
  const s = String(str);
  return s.length >= len ? s.slice(0, len) : s + ' '.repeat(len - s.length);
}

const COL_PORT = 7;
const COL_PID = 8;
const COL_PROC = 20;
const COL_STATUS = 9;
const COL_TRAFFIC = 12;

function Row({ row, selected, traffic }) {
  const color = portColor(row);
  const spark = sparkline(traffic, 10);
  const isSelected = selected;

  const portStr = pad(row.port, COL_PORT);
  const pidStr = pad(row.pid ?? '-', COL_PID);
  const procStr = pad(row.name, COL_PROC);
  const statusStr = pad(row.status, COL_STATUS);
  const trafficStr = pad(spark, COL_TRAFFIC);

  const bg = isSelected ? chalk.bgBlue : (s) => s;

  const colorFn = color === 'green' ? chalk.green
    : color === 'red' ? chalk.red
    : chalk.dim;

  const line = bg(colorFn(
    `${portStr}${pidStr}${procStr}${statusStr}${trafficStr}`
  ));

  return <Text>{line}</Text>;
}

function Header() {
  const portStr = pad('PORT', COL_PORT);
  const pidStr = pad('PID', COL_PID);
  const procStr = pad('PROCESS', COL_PROC);
  const statusStr = pad('STATUS', COL_STATUS);
  const trafficStr = pad('TRAFFIC', COL_TRAFFIC);
  return (
    <Text bold>
      {chalk.bold.cyan(`${portStr}${pidStr}${procStr}${statusStr}${trafficStr}`)}
    </Text>
  );
}

export function App() {
  const { exit } = useApp();
  const [rows, setRows] = useState([]);
  const [filter, setFilter] = useState('');
  const [selected, setSelected] = useState(0);
  const [mode, setMode] = useState('normal'); // 'normal' | 'filter' | 'confirm'
  const [status, setStatus] = useState('');
  const historyRef = useRef(new Map());
  const prevCountRef = useRef(new Map());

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

  const filtered = rows.filter(r => {
    if (!filter) return true;
    const f = filter.toLowerCase();
    return String(r.port).includes(f) || r.name.toLowerCase().includes(f);
  });

  const safeSelected = Math.min(selected, Math.max(0, filtered.length - 1));

  useInput((input, key) => {
    if (mode === 'filter') {
      if (key.escape) {
        setMode('normal');
        setFilter('');
      } else if (key.return) {
        setMode('normal');
      } else if (key.backspace || key.delete) {
        setFilter(f => f.slice(0, -1));
      } else if (input && !key.ctrl && !key.meta) {
        setFilter(f => f + input);
      }
      return;
    }

    if (mode === 'confirm') {
      if (input === 'y' || input === 'Y') {
        const target = filtered[safeSelected];
        if (target) {
          const ok = killPort(target.pid);
          setStatus(ok ? `Killed PID ${target.pid} (port ${target.port})` : `Failed to kill PID ${target.pid}`);
        }
        setMode('normal');
      } else {
        setStatus('Kill cancelled');
        setMode('normal');
      }
      return;
    }

    // Normal mode
    if (key.upArrow) {
      setSelected(s => Math.max(0, s - 1));
    } else if (key.downArrow) {
      setSelected(s => Math.min(filtered.length - 1, s + 1));
    } else if (input === 'k' || input === 'K') {
      const target = filtered[safeSelected];
      if (target) {
        setStatus(`Kill port ${target.port} (PID ${target.pid})? [y/N]`);
        setMode('confirm');
      }
    } else if (input === '/') {
      setMode('filter');
      setFilter('');
    } else if (key.escape || input === 'q') {
      exit();
    } else if (key.return && filter === '' && mode === 'normal') {
      setMode('filter');
    }
  });

  const modeLabel = mode === 'filter'
    ? chalk.yellow(`Filter: ${filter}█`)
    : mode === 'confirm'
    ? chalk.red(status)
    : filter
    ? chalk.yellow(`Filter: ${filter}  [ESC to clear, / to edit]`)
    : chalk.dim('/ filter  ↑↓ navigate  K kill  Q quit');

  return (
    <Box flexDirection="column" paddingX={1}>
      <Box marginBottom={1}>
        <Text bold>{chalk.bold.white('portmap')} {chalk.dim('─ live port dashboard')}</Text>
      </Box>

      <Header />
      <Text>{chalk.dim('─'.repeat(COL_PORT + COL_PID + COL_PROC + COL_STATUS + COL_TRAFFIC))}</Text>

      {filtered.length === 0 ? (
        <Text>{chalk.dim('No listening ports found')}</Text>
      ) : (
        filtered.map((r, i) => (
          <Row
            key={`${r.port}-${r.pid}`}
            row={r}
            selected={i === safeSelected}
            traffic={historyRef.current.get(r.port) || Array(10).fill(0)}
          />
        ))
      )}

      <Text>{chalk.dim('─'.repeat(COL_PORT + COL_PID + COL_PROC + COL_STATUS + COL_TRAFFIC))}</Text>

      <Box marginTop={0}>
        <Text>{modeLabel}</Text>
      </Box>

      {status && mode === 'normal' && (
        <Text>{chalk.greenBright(status)}</Text>
      )}
    </Box>
  );
}
