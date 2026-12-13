import './style.css';
import { initUI } from './ui/panels';

initUI()
  .then(() => { document.documentElement.dataset.appReady = 'true'; })
  .catch(console.error);
