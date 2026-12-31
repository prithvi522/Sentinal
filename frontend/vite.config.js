import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: Number(process.env.SENTINEL_FRONTEND_PORT || 5175),
    strictPort: true,
    proxy: {
      '/api/v1': {
        target: `http://127.0.0.1:${process.env.SENTINEL_BACKEND_PORT || '8001'}`,
        changeOrigin: true,
        ws: true,
      },
    },
  },
});
