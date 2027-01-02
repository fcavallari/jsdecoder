import { defineConfig } from 'vite';

// The built page may load only its own files and may not talk to any server, so "nothing leaves this
// browser" is enforced by the browser as well as by the code. Dev mode is left alone: Vite's hot reload
// needs inline scripts and a socket.
const POLICY = [
  "default-src 'none'",
  // 'wasm-unsafe-eval' lets the page compile WebAssembly (the sandbox interpreter). It does not allow eval().
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

const contentSecurityPolicy = {
  name: 'content-security-policy',
  apply: 'build',
  transformIndexHtml: () => [
    { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: POLICY }, injectTo: 'head-prepend' },
    { tag: 'meta', attrs: { name: 'referrer', content: 'no-referrer' }, injectTo: 'head-prepend' },
    { tag: 'meta', attrs: { name: 'jsdecoder-revision', content: process.env.GITHUB_SHA || 'local' }, injectTo: 'head-prepend' },
  ],
};

export default defineConfig({
  base: '/jsdecoder/',
  root: 'web',
  plugins: [contentSecurityPolicy],
  worker: { format: 'es' },
  build: { outDir: '../dist', emptyOutDir: true, modulePreload: { polyfill: false } },
});
