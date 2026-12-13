import { defineConfig } from 'vitest/config';
import tailwindcss from '@tailwindcss/vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-corrupted-oracle/',
  build: {
    outDir: 'dist',
    sourcemap: true,
    target: 'es2022',
    rollupOptions: { input: { index: 'index.html' } },
  },
  plugins: [
    tailwindcss(),
    pyodideAssets(),
    pythonKit({ fileName: 'corrupted-oracle-python-kit.zip', prefix: 'corrupted-oracle-python-kit' }),
  ],
  test: {
    include: ['src/**/*.test.ts'],
  },
});
