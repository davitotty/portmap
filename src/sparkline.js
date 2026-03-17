const BRAILLE = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

export function sparkline(values, width = 10) {
  if (!values || values.length === 0) {
    return '▁'.repeat(width);
  }

  // Pad or trim to width
  const padded = values.length >= width
    ? values.slice(-width)
    : [...Array(width - values.length).fill(0), ...values];

  const max = Math.max(...padded, 1);
  return padded
    .map(v => BRAILLE[Math.min(BRAILLE.length - 1, Math.floor((v / max) * (BRAILLE.length - 1)))])
    .join('');
}

export function updateHistory(historyMap, port, delta) {
  if (!historyMap.has(port)) {
    historyMap.set(port, Array(10).fill(0));
  }
  const arr = historyMap.get(port);
  arr.push(delta);
  if (arr.length > 10) arr.shift();
  return arr;
}
