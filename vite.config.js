import { defineConfig } from 'vite';

export default defineConfig({
  base: '/jsdecoder/',
  root: 'web',
  build: { outDir: '../dist', emptyOutDir: true },
});
