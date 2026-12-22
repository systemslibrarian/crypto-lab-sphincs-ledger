import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// GitHub Pages deploys to https://<user>.github.io/<repo>/
// Base path must match the repo name for asset resolution.
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'sphincs-ledger-python-kit.zip', prefix: 'sphincs-ledger-python-kit' }),
  ],
  base: '/crypto-lab-sphincs-ledger/',
  build: {
    outDir: 'dist',
    target: 'es2022',
  },
});
