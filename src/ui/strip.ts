/**
 * The exhibit strip: a numbered jump menu to every exhibit, in page order, under the hero and the
 * Challenge callout. The numbers are aria-hidden, so each link is named by its title alone.
 */
export const EXHIBITS: ReadonlyArray<{ readonly id: string; readonly title: string }> = [
  { id: 'kat-and-model-scope', title: 'KAT and model scope' },
  { id: 'generator-comparison', title: 'Generator comparison' },
  { id: 'attack-theater', title: 'Trapdoor attack theater' },
  { id: 'statistics-section', title: 'Statistical tests' },
  { id: 'challenge', title: 'Challenge' },
];

export function createExhibitStrip(): HTMLElement {
  const strip = document.createElement('nav');
  strip.className = 'exhibit-strip';
  strip.setAttribute('aria-label', 'Exhibits');
  const items = EXHIBITS.map(({ id, title }, index) =>
    `<li><a class="exhibit-strip-item" href="#${id}"><span class="exhibit-strip-num" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span> ${title}</a></li>`);
  strip.innerHTML = `<ol role="list">${items.join('')}</ol>`;
  return strip;
}

/**
 * The strip underlines the exhibit being read: the last one whose top has passed just under the
 * sticky top bar, where a strip link lands it (scroll-margin-top is 5rem).
 */
export function trackExhibitStrip(strip: HTMLElement): void {
  const links = Array.from(strip.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const targets = EXHIBITS.map(({ id }) => document.getElementById(id));
  let frame = 0;
  const update = (): void => {
    frame = 0;
    let current = -1;
    targets.forEach((target, index) => {
      if (target && target.getBoundingClientRect().top <= 96) current = index;
    });
    links.forEach((link, index) => {
      if (index === current) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    });
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!frame) frame = requestAnimationFrame(update);
    },
    { passive: true },
  );
  update();
}
