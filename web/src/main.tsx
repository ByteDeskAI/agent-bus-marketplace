import '@helms-ai/ui/css/fonts.css';
import '@helms-ai/tokens/index.css';
import '@helms-ai/ui/css/base/reset.css';
import '@helms-ai/ui/css/base/reduced-motion.css';
import './styles/marketplace.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
