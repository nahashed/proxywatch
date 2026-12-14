// Keep mdBook's native template while labelling controls in the book's language.
(() => {
  const ru = document.documentElement.lang === 'ru';
  const toggle = document.getElementById('mdbook-sidebar-toggle-anchor');
  toggle?.setAttribute('aria-label', ru ? 'Оглавление' : 'Table of contents');
  const search = document.getElementById('mdbook-searchbar');
  search?.setAttribute('aria-label', ru ? 'Поиск по руководству' : 'Search this guide');
  if (!ru) return;

  const labels = new Map([
    ['Table of contents', 'Оглавление'],
    ['Toggle Table of Contents', 'Показать или скрыть оглавление'],
    ['Change theme', 'Сменить тему'],
    ['Themes', 'Темы'],
    ['Toggle Searchbar', 'Открыть или закрыть поиск'],
    ['Search (`/`)', 'Поиск (/)'],
    ['Search this book ...', 'Поиск по руководству'],
    ['Git repository', 'Репозиторий на GitHub'],
    ['Page navigation', 'Переход между главами'],
    ['Previous chapter', 'Предыдущая глава'],
    ['Next chapter', 'Следующая глава'],
    ['Copy to clipboard', 'Скопировать'],
    ['Copied!', 'Скопировано'],
    ['Clipboard error!', 'Не удалось скопировать'],
    ['Auto', 'Системная'], ['Light', 'Светлая'], ['Navy', 'Тёмная'],
    ['Keyboard shortcuts', 'Сочетания клавиш']
  ]);
  for (const attr of ['title', 'aria-label', 'placeholder']) {
    document.querySelectorAll(`[${attr}]`).forEach(element => {
      const label = labels.get(element.getAttribute(attr));
      if (label) element.setAttribute(attr, label);
    });
  }
  document.querySelectorAll('.theme, .mdbook-help-title').forEach(element => {
    const label = labels.get(element.textContent);
    if (label) element.textContent = label;
  });
  const help = ['перейти к другой главе', 'найти в руководстве', 'открыть справку', 'закрыть справку'];
  document.querySelectorAll('#mdbook-help-popup p').forEach((line, i) => {
    const keys = line.querySelectorAll('kbd');
    if (keys.length && help[i]) line.replaceChildren(...keys, ' ', help[i]);
  });

  // Search and clipboard feedback are updated by mdBook after the initial render.
  const feedback = new MutationObserver(records => {
    for (const {target} of records) {
      const text = target.textContent;
      const message = text.match(/^(No|\d+) search results? for '(.*)'[.:]$/u);
      if (message) {
        target.textContent = message[1] === 'No'
          ? `По запросу «${message[2]}» ничего не найдено`
          : `Результаты по запросу «${message[2]}» (${message[1]})`;
      } else if (labels.has(text)) {
        target.textContent = labels.get(text);
      }
    }
  });
  document.querySelectorAll('#mdbook-searchresults-header, .tooltiptext')
    .forEach(element => feedback.observe(element, {childList: true}));
})();
