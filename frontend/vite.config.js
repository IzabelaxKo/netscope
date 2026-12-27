import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:5000',
        // Backend routes are registered without an /api prefix (e.g. /auth/me),
        // so strip /api before forwarding to Flask.
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
  build: {
    // Split vendor code from app code so the browser can cache the large,
    // rarely-changing React/lucide bundle separately from your application code.
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom', 'lucide-react', 'js-cookie'],
        },
      },
    },
  },
})
