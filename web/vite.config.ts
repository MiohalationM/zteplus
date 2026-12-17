import { defineConfig } from 'vite'

export default defineConfig({
  build: {
    outDir: '../src/zteplus/web/dist',
    emptyOutDir: true,
    target: 'es2020',
    license: { fileName: 'licenses.txt' },
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/preact')) return 'runtime'
          if (id.includes('node_modules/lucide-preact')) return 'icons'
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': { target: 'http://127.0.0.1:9099', ws: true },
      '/panel': 'http://127.0.0.1:9099',
    },
  },
})
