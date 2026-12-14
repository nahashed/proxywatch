'use strict';

const root = document.documentElement;
const ru = root.lang === 'ru';
const dark = window.matchMedia('(prefers-color-scheme: dark)');
function applyTheme() {
  let preference;
  try { preference = localStorage.getItem('mdbook-theme'); } catch {}
  root.classList.toggle('navy', preference ? ['navy', 'coal', 'ayu'].includes(preference) : dark.matches);
}
applyTheme();
dark.addEventListener('change', applyTheme);
window.addEventListener('pageshow', applyTheme);
document.addEventListener('DOMContentLoaded', () => {
  const theme = document.querySelector('#theme');
  theme.hidden = false;
  theme.onclick = () => {
    const navy = root.classList.toggle('navy');
    try { localStorage.setItem('mdbook-theme', navy ? 'navy' : 'light'); } catch {}
  };

  const demo = document.querySelector('figure');
  const simulate = demo.querySelector('button');
  const status = demo.querySelector('output');
  const first = demo.querySelector('.latency');
  const original = [simulate.textContent, status.textContent, first.textContent];
  simulate.hidden = false;
  simulate.onclick = () => {
    const backup = demo.classList.toggle('backup');
    simulate.textContent = backup ? simulate.dataset.recover : original[0];
    status.textContent = backup ? status.dataset.backup : original[1];
    first.textContent = backup ? (ru ? 'сбой' : 'down') : original[2];
  };

  const code = document.querySelector('.shell code');
  const copy = document.querySelector('#copy');
  const feedback = document.querySelector('#feedback');
  let timer;
  copy.hidden = !navigator.clipboard;
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      feedback.textContent = ru ? 'Скопировано' : 'Copied';
    } catch {
      window.getSelection().selectAllChildren(code);
      feedback.textContent = ru ? 'Скопируйте выделенный текст' : 'Copy the selected text';
    }
    clearTimeout(timer);
    timer = setTimeout(() => feedback.textContent = '', 2400);
  };
});
