import { mount } from 'svelte';
// Noto Sans Mono (SIL OFL 1.1), bundled locally so the CSP (font-src 'self') holds.
import '@fontsource/noto-sans-mono/latin-400.css';
import '@fontsource/noto-sans-mono/latin-500.css';
import '@fontsource/noto-sans-mono/latin-600.css';
import '@fontsource/noto-sans-mono/latin-700.css';
import '@fontsource/noto-sans-mono/latin-800.css';
import './app.css';
import App from './App.svelte';

export default mount(App, { target: document.getElementById('app')! });
