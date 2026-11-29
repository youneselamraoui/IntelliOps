import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  // pour corriger le problème de rechargement automatique 
  server: {
    watch: {
      usePolling: true,
    },
  },
})
