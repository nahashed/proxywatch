// Keep mdBook's native template while labelling controls in the book's language.
(() => {
  const ru = document.documentElement.lang === 'ru';
  const themes = document.getElementById('mdbook-theme-list');
  const themeToggle = document.getElementById('mdbook-theme-toggle');
  if (themes && themeToggle) {
    // Migrate a saved choice through mdBook before removing the duplicate
    // list items. Its arrow keys navigate siblings, including hidden ones.
    const button = name => themes.querySelector('#mdbook-theme-' + name);
    for (const [old, current] of [['rust', 'light'], ['coal', 'navy'], ['ayu', 'navy']]) {
      const item = button(old);
      if (item?.classList.contains('theme-selected')) button(current).click();
      item?.closest('li').remove();
    }
    const names = ru ? ['Системная', 'Светлая', 'Тёмная'] : ['System', 'Light', 'Dark'];
    const choices = ['default_theme', 'light', 'navy'].map(button);
    choices.forEach((item, i) => {
      item.textContent = names[i];
      item.setAttribute('role', 'menuitemradio');
    });
    function syncChoice() {
      for (const item of choices) {
        item.setAttribute('aria-checked', item.classList.contains('theme-selected'));
      }
    }
    syncChoice();
    themeToggle.addEventListener('click', () => {
      if (themeToggle.getAttribute('aria-expanded') === 'true') {
        themes.querySelector('.theme-selected')?.focus();
      }
    });
    themes.addEventListener('click', event => {
      if (!event.target.closest('button.theme')) return;
      syncChoice();
      themeToggle.click();
    });
  }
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
    ['Keyboard shortcuts', 'Сочетания клавиш']
  ]);
  for (const attr of ['title', 'aria-label', 'placeholder']) {
    document.querySelectorAll(`[${attr}]`).forEach(element => {
      const label = labels.get(element.getAttribute(attr));
      if (label) element.setAttribute(attr, label);
    });
  }
  document.querySelectorAll('.mdbook-help-title').forEach(element => {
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
