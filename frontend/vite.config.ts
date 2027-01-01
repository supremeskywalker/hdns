import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: { port: 8080, strictPort: true, proxy: { '/api': process.env.HDNS_API_TARGET ?? 'http://127.0.0.1:8081' } },
  preview: { port: 8080, strictPort: true, proxy: { '/api': process.env.HDNS_API_TARGET ?? 'http://127.0.0.1:8081' } },
  build: { rollupOptions: { output: { manualChunks: { charts: ['recharts'], vendor: ['react', 'react-dom', 'react-router-dom', '@tanstack/react-query'] } } } },
  test: { environment: 'jsdom', setupFiles: ['./src/test/setup.ts'], restoreMocks: true },
})
