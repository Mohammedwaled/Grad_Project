const pages = ['dashboard','network','scenarios','evidence','whatif','pipeline','ai','reports'];

export function mountNavigation() {
  const links = Array.from(document.querySelectorAll('[data-module]'));
  const panels = new Map(pages.map(name => [name, document.getElementById('tab-' + name)]));

  function open(name, {focus = true, writeUrl = true} = {}) {
    if (!panels.has(name)) name = 'network';
    for (const [key, panel] of panels) panel.classList.toggle('hidden', key !== name);
    for (const link of links) {
      if (link.dataset.module === name) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    if (writeUrl && location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
    if (focus) {
      panels.get(name).querySelector('h1')?.focus({preventScroll:true});
      window.scrollTo(0, 0);
    }
  }

  document.addEventListener('click', event => {
    const action = event.target.closest('[data-module], [data-open]');
    if (!action || action.closest('#login-page')) return;
    event.preventDefault();
    open(action.dataset.module || action.dataset.open);
  });
  window.addEventListener('hashchange', () => open(location.hash.slice(1), {writeUrl:false}));
  open(location.hash.slice(1), {focus:false, writeUrl:false});
  return {open};
}
