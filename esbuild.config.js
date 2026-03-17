import { build } from 'esbuild';
import { mkdirSync } from 'fs';

mkdirSync('./bin', { recursive: true });

await build({
  entryPoints: ['src/index.js'],
  bundle: true,
  platform: 'node',
  target: 'node18',
  outfile: 'bin/portmap.mjs',
  format: 'esm',
  banner: {
    js: '#!/usr/bin/env node',
  },
  jsx: 'transform',
  jsxFactory: 'React.createElement',
  jsxFragment: 'React.Fragment',
  loader: { '.js': 'jsx', '.jsx': 'jsx' },
  // Keep ALL node_modules as external — only transpile our source JSX
  packages: 'external',
});

console.log('Build complete → bin/portmap.mjs');
