/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          dark: {
            bg: '#020617',
            card: '#0f172a',
            border: '#1e293b',
            accent: '#0ea5e9',
            ai: '#8b5cf6',
          },
          light: {
            bg: '#f8fafc',
            card: '#ffffff',
            border: '#e2e8f0',
            accent: '#0284c7',
            ai: '#7c3aed',
          }
        }
      },
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular'],
      },
    },
  },
  plugins: [],
}
