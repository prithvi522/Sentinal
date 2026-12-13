import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    strictPort: true,
    proxy: {
      '/api/v1': {
        target: `http://127.0.0.1:${process.env.SENTINEL_BACKEND_PORT || '8000'}`,
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
