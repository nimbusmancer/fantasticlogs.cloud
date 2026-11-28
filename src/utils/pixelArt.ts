/**
 * Crisp high-resolution 16-bit style inline pixel-art sprites for TheCloud.Events.
 * Every sprite compiles from an ASCII pixel grid into merged horizontal <rect>
 * runs with shape-rendering="crispEdges" and razor-thin 1-pixel outlines.
 */

type Palette = Record<string, string>;

interface SvgOptions {
  className?: string;
  width?: number;
  height?: number;
  ariaHidden?: boolean;
  label?: string;
}

export function gridToSvg(rows: string[], palette: Palette, opts: SvgOptions = {}): string {
  const h = rows.length;
  const w = Math.max(...rows.map(r => r.length));
  const groups = new Map<string, string[]>();

  for (let y = 0; y < h; y++) {
    const row = rows[y];
    let x = 0;
    while (x < row.length) {
      const ch = row[x];
      const fill = palette[ch];
      if (!fill) {
        x++;
        continue;
      }
      let span = 1;
      while (x + span < row.length && row[x + span] === ch) span++;
      if (!groups.has(fill)) groups.set(fill, []);
      groups.get(fill)!.push(`<rect x="${x}" y="${y}" width="${span}" height="1"/>`);
      x += span;
    }
  }

  const body = [...groups.entries()]
    .map(([fill, rects]) => `<g fill="${fill}">${rects.join('')}</g>`)
    .join('');

  const attrs = [
    `xmlns="http://www.w3.org/2000/svg"`,
    `viewBox="0 0 ${w} ${h}"`,
    `shape-rendering="crispEdges"`,
    opts.width ? `width="${opts.width}"` : '',
    opts.height ? `height="${opts.height}"` : '',
    opts.className ? `class="${opts.className}"` : '',
    opts.label
      ? `role="img" aria-label="${opts.label}"`
      : `aria-hidden="${opts.ariaHidden === false ? 'false' : 'true'}"`,
  ].filter(Boolean).join(' ');

  return `<svg ${attrs}>${body}</svg>`;
}

/* ── 18×18 Crisp 1px-Line Pixel-Art ATT&CK Tactic Icons ───── */
const TACTIC_GRIDS: Record<string, string[]> = {
  // Fine key
  'initial-access': [
    '..................',
    '..................',
    '....ooooo.........',
    '...oaaaaao........',
    '..oaa...aao.......',
    '..oa..o..ao.......',
    '..oa..o..ao.......',
    '..oaa...aaooooooo.',
    '...oaaaaaoaaaaaaao',
    '....ooooo....o.o.o',
    '.............o...o',
    '.............o...o',
    '.................o',
    '..................',
    '..................',
    '..................',
    '..................',
    '..................',
  ],
  // Crisp lightning bolt
  'execution': [
    '.........oooooo...',
    '........oaaaao....',
    '.......oaaaao.....',
    '......oaaaao......',
    '.....oaaaao.......',
    '....oaaaao........',
    '...oaaaaaooooo....',
    '...oaaaaaaaaao....',
    '....ooooooaaao....',
    '........oaaaao....',
    '.......oaaaao.....',
    '......oaaaao......',
    '.....oaaaao.......',
    '....oaaaao........',
    '...oaaaao.........',
    '...ooooo..........',
    '..................',
    '..................',
  ],
  // Crisp anchor
  'persistence': [
    '.......oooo.......',
    '......oa..ao......',
    '......oa..ao......',
    '.......oooo.......',
    '........oo........',
    '....oooooooooo....',
    '........oo........',
    '........oo........',
    '........oo........',
    '..o.....oo.....o..',
    '.ooo....oo....ooo.',
    '..o.o...oo...o.o..',
    '..o..o..oo..o..o..',
    '...o..oaooao..o...',
    '....oo.oooo.oo....',
    '......oooooo......',
    '........oo........',
    '..................',
  ],
  // Crisp royal crown
  'privilege-escalation': [
    '..................',
    '..................',
    '........oo........',
    '..o....o..o....o..',
    '.oao...oaao...oao.',
    '..o.o..oaao..o.o..',
    '..oaoooaaaaoooao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaoaaaaoaaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaaaaaaaaaao..',
    '..oooooooooooooo..',
    '...oaaaaaaaaaao...',
    '...oooooooooooo...',
    '..................',
    '..................',
    '..................',
    '..................',
  ],
  // Whisper mist / stealth ghost
  'stealth': [
    '..................',
    '......oooooo......',
    '....ooaaaaaaoo....',
    '...oaaaaaaaaaao...',
    '..oaaaaaaaaaaaao..',
    '..oaaaooaaaooaao..',
    '..oaaaooaaaooaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaaaaaaaaaaao..',
    '..oaaoaaoaaoaaao..',
    '..oao.oo.oo..oao..',
    '..oo..oo.oo...oo..',
    '..................',
    '..................',
    '..................',
  ],
  // Cracked shield
  'defense-impairment': [
    '..................',
    '...oooooooooooo...',
    '..oaaaaa.aaaaaao..',
    '..oaaaaaoaaaaaao..',
    '..oaaaa.oaaaaaao..',
    '..oaaaaaoaaaaaao..',
    '..oaaaa.oaaaaaao..',
    '..oaaaaaoaaaaaao..',
    '...oaaa.oaaaaao...',
    '...oaaaaoaaaaao...',
    '....oaa.oaaaao....',
    '....oaaaoaaaao....',
    '.....oa.oaaao.....',
    '......o.oaao......',
    '.......o.ao.......',
    '........oo........',
    '..................',
    '..................',
  ],
  // Keycard / credential badge
  'credential-access': [
    '..................',
    '..................',
    '..................',
    '..oooooooooooooo..',
    '.oaaaaaaaaaaaaaao.',
    '.oaaaooaaaaaaaaao.',
    '.oaao..oaooooooao.',
    '.oaao..oaaaaaaaao.',
    '.oaaaooaaaoooooao.',
    '.oaaaaaaaaaaaaaao.',
    '.oaaaooooaoooo.ao.',
    '.oaaaaaaaaaaaaaao.',
    '..oooooooooooooo..',
    '..................',
    '..................',
    '..................',
    '..................',
    '..................',
  ],
  // Crisp magnifying glass / radar
  'discovery': [
    '..................',
    '....oooooo........',
    '...oaaaaaao.......',
    '..oaa....aao......',
    '.oaa..oo..aao.....',
    '.oa..o..o..ao.....',
    '.oa..o..o..ao.....',
    '.oaa..oo..aao.....',
    '..oaa....aao......',
    '...oaaaaaaoo......',
    '....ooooooaao.....',
    '..........oaao....',
    '...........oaao...',
    '............oaao..',
    '.............oaao.',
    '..............ooo.',
    '..................',
    '..................',
  ],
  // Crisp dual stepping arrows
  'lateral-movement': [
    '..................',
    '...........o......',
    '...........oo.....',
    '...........oao....',
    '..ooooooooooaao...',
    '..oaaaaaaaaaaao...',
    '..ooooooooooaao...',
    '...........oao....',
    '...........oo.....',
    '......o....o......',
    '.....oo...........',
    '....oao...........',
    '...oaaoooooooooo..',
    '...oaaaaaaaaaaao..',
    '...oaaoooooooooo..',
    '....oao...........',
    '.....oo...........',
    '......o...........',
  ],
  // Crisp archive crate
  'collection': [
    '..................',
    '..................',
    '..oooooooooooooo..',
    '.oaaaaaaaaaaaaaao.',
    '.oaaaaaaaaaaaaaao.',
    '..oooooooooooooo..',
    '...oaaaaaaaaaao...',
    '...oaaaooooaaao...',
    '...oaao....oaao...',
    '...oaaaooooaaao...',
    '...oaaaaaaaaaao...',
    '...oaaaaaaaaaao...',
    '...oaaaaaaaaaao...',
    '...oooooooooooo...',
    '..................',
    '..................',
    '..................',
    '..................',
  ],
  // Crisp upward paper plane / exfil beam
  'exfiltration': [
    '..............ooo.',
    '............oooao.',
    '..........ooaaaao.',
    '........ooaaaaaao.',
    '......ooaaaaaaaao.',
    '....ooaaaaaoaaaao.',
    '..ooaaaaaao.oaaao.',
    '.oaaaaaaao..oaaao.',
    '..oooooo....oaaao.',
    '......oao..oaaaao.',
    '......oaao.oaaao..',
    '......oaaaooaaao..',
    '......oao.oaaao...',
    '......oo...oao....',
    '............o.....',
    '..................',
    '..................',
    '..................',
  ],
  // Storm cloud + crisp bolt
  'impact': [
    '..................',
    '......oooooo......',
    '....ooaaaaaaoo....',
    '...oaaaaaaaaaaooo.',
    '..oaaaaaaaaaaaaaao',
    '.oaaaaaaaaaaaaaaao',
    '.oaaaaaaaaaaaaaaao',
    '..ooooooooooooooo.',
    '........ooo.......',
    '.......oaao.......',
    '......oaao........',
    '.....oaaaao.......',
    '......oooao.......',
    '........oao.......',
    '.......oao........',
    '......oo..........',
    '..................',
    '..................',
  ],
};

const TACTIC_PALETTE: Palette = {
  o: 'currentColor',
  a: 'var(--sky-icon-fill)',
};

export function tacticPixelIcon(slug: string, size = 18): string {
  const grid = TACTIC_GRIDS[slug] ?? TACTIC_GRIDS['discovery'];
  return gridToSvg(grid, TACTIC_PALETTE, {
    width: size,
    height: size,
    className: 'px-tactic-icon',
  });
}

/* ── High-Res 1px-Line Pixel Sky Sprites ──────────────────── */
const CLOUD_PALETTE: Palette = {
  o: 'var(--sky-cloud-outline)',
  w: 'var(--sky-cloud-body)',
  h: 'var(--sky-cloud-hi)',
  s: 'var(--sky-cloud-shade)',
  m: 'var(--sky-cloud-mid)',
};

// 64×25 lush 16-bit cumulus cloud
export const PIXEL_CLOUD_LG = gridToSvg(
  [
    '......................oooooooooo................................',
    '...................ooohhhhhhhhhhooo.............................',
    '.................oohhhwwwwwwwwwwhhhoo...........................',
    '................ohhhwwwwwwwwwwwwwwhhho..........................',
    '...............ohhwwwwwwwwwwwwwwwwwwhho....ooooooo..............',
    '..............ohwwwwwwwwwwwwwwwwwwwwwwhoooohhhhhhhoo............',
    '.............ohwwwwwwwwwwwwwwwwwwwwwwwwwwohhwwwwwwhho...........',
    '.........oooohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho..........',
    '.......oohhhwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho.........',
    '......ohhwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhoo......',
    '.....ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhhho.....',
    '....ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo.....',
    '..oohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho...',
    '.ohhwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho..',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho.',
    'ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo',
    'owwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo',
    'owmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmwo',
    'owmmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmmwo',
    'osmmmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmmmso',
    'osssmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssso',
    '.ossssssmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssssso.',
    '..osssssssssssssssssssssssssssssssssssssssssssssssssssssssssso..',
    '...osssssssssssssssssssssssssssssssssssssssssssssssssssssssso...',
    '....oooooooooooooooooooooooooooooooooooooooooooooooooooooooo....',
  ],
  CLOUD_PALETTE,
  { width: 128, height: 50, className: 'px-cloud px-cloud-lg' }
);

// 44×18 medium high-res puff cloud
export const PIXEL_CLOUD_MD = gridToSvg(
  [
    '..............ooooooo.......................',
    '............oohhhhhhhoo.....................',
    '...........ohhwwwwwwwhho....................',
    '..........ohwwwwwwwwwwhho....ooooo..........',
    '.........ohwwwwwwwwwwwwwho.oohhhhoo.........',
    '.....oooohwwwwwwwwwwwwwwwwhhwwwwwwho........',
    '....ohhhwwwwwwwwwwwwwwwwwwwwwwwwwwwho.......',
    '...ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhoo....',
    '..ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhho...',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo..',
    'ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    'owwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo',
    'owmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmwo',
    'osmmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmmso',
    'osssmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssso',
    '.osssssssssssssssssssssssssssssssssssssssso.',
    '..osssssssssssssssssssssssssssssssssssssso..',
    '...oooooooooooooooooooooooooooooooooooooo...',
  ],
  CLOUD_PALETTE,
  { width: 88, height: 36, className: 'px-cloud px-cloud-md' }
);

// 30×12 dainty high-altitude wisp cloud
export const PIXEL_CLOUD_SM = gridToSvg(
  [
    '.........oooooo...............',
    '.......oohhhhhhoo.............',
    '......ohhwwwwwwhho..oooo......',
    '....oohwwwwwwwwwwhohhwwho.....',
    '...ohwwwwwwwwwwwwwwwwwwwwo....',
    '..ohwwwwwwwwwwwwwwwwwwwwwwo...',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwo..',
    'ohwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    'owmmwwwwwwwwwwwwwwwwwwwwwwmmwo',
    'osssmmmmmmmmmmmmmmmmmmmmmmssso',
    '.osssssssssssssssssssssssssso.',
    '..oooooooooooooooooooooooooo..',
  ],
  CLOUD_PALETTE,
  { width: 60, height: 24, className: 'px-cloud px-cloud-sm' }
);

// 76×20 wide flat-bottom stratocumulus bank
export const PIXEL_CLOUD_WIDE = gridToSvg(
  [
    '............................ooooooooooo.....................................',
    '.........................ooohhhhhhhhhhhoo...................................',
    '........................ohhwwwwwwwwwwwwhho.........oooooooo.................',
    '..............ooooooo..ohwwwwwwwwwwwwwwwwho.....ooohhhhhhhhoo...............',
    '............oohhhhhhhoohwwwwwwwwwwwwwwwwwwho...ohhwwwwwwwwwwhho.............',
    '...........ohhwwwwwwwhhwwwwwwwwwwwwwwwwwwwwho.ohwwwwwwwwwwwwwwho............',
    '..........ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhohwwwwwwwwwwwwwwwwhooo.........',
    '......oooohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhhhoo.......',
    '....oohhhwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhho......',
    '...ohhwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo.....',
    '..ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwho...',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhho..',
    'ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    'owwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo',
    'owmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmwo',
    'osmmmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmmmso',
    'osssmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssso',
    '.osssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssso.',
    '..osssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssssso..',
    '...oooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooo...',
  ],
  CLOUD_PALETTE,
  { width: 152, height: 40, className: 'px-cloud px-cloud-wide' }
);

// 46×10 slender high-altitude cirrus streak
export const PIXEL_CLOUD_WISP = gridToSvg(
  [
    '..................ooooooooo...................',
    '...............ooohhhhhhhhhoo.................',
    '.........oooooohhwwwwwwwwwwwhhooo.............',
    '......oohhhhhhwwwwwwwwwwwwwwwwwwhhoo..........',
    '....oohwwwwwwwwwwwwwwwwwwwwwwwwwwwwhhoo.......',
    '..oohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhho....',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo...',
    'osmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmso..',
    '.osssssssssssssssssssssssssssssssssssssssso...',
    '..oooooooooooooooooooooooooooooooooooooooo....',
  ],
  CLOUD_PALETTE,
  { width: 92, height: 20, className: 'px-cloud px-cloud-wisp' }
);

// 28×28 sharp pixel sun
export const PIXEL_SUN = gridToSvg(
  [
    '.............rr.............',
    '.............rr.............',
    '....r........rr........r....',
    '.....r.......rr.......r.....',
    '......r..............r......',
    '.......r....oooo....r.......',
    '..........ooYYYYoo..........',
    '.........oYYhhhhYYo.........',
    '........oYhhhYYhhYYo........',
    '.......oYhhYYYYYYYYYo.......',
    '......oYhhYYYYYYYYYYYo......',
    '......oYhYYYYYYYYYYYYo......',
    '......oYYYYYYYYYYYYYYo......',
    'rrrr..oYYYYYYYYYYYYYYo..rrrr',
    'rrrr..oYYYYYYYYYYYYYYo..rrrr',
    '......oYYYYYYYYYYYYYYo......',
    '......oYYYYYYYYYYYYYYo......',
    '......oYYYYYYYYYYYYYYo......',
    '.......oYYYYYYYYYYYYo.......',
    '........oYYYYYYYYYYo........',
    '.........oYYYYYYYYo.........',
    '..........ooYYYYoo..........',
    '.......r....oooo....r.......',
    '......r..............r......',
    '.....r.......rr.......r.....',
    '....r........rr........r....',
    '.............rr.............',
    '.............rr.............',
  ],
  {
    r: '#eab338',
    o: '#d98a1c',
    Y: '#fde047',
    h: '#fef9c3',
  },
  { width: 42, height: 42, className: 'px-celestial px-sun' }
);

// 28×28 sharp pixel crescent moon + crisp sparkle stars
export const PIXEL_MOON = gridToSvg(
  [
    '......................s.....',
    '......................s.....',
    '.........oooooo.....sssss...',
    '.......ooMMMMMMo......s.....',
    '......oMMhhhhMMo......s.....',
    '.....oMMhhhMMMo.............',
    '....oMMhhMMMo...............',
    '....oMMhMMMo................',
    '...oMMhMMMo.................',
    '...oMMMMMo..................',
    '...oMMMMMo...........t......',
    '...oMMMMMo..........ttt.....',
    '...oMMMMMo...........t......',
    '...oMMMMMMo.................',
    '...oMMMMMMo.................',
    '....oMMMMMMo................',
    '....oMMMMMMMo..........s....',
    '.....oMMMMMMMo........sss...',
    '......oMMMMMMMo........s....',
    '.......oMMMMMMMMoo..........',
    '........ooMMMMMMMMoo........',
    '..........oooMMMMMMo........',
    '.............ooooooo........',
    '............................',
    '............................',
    '............................',
    '............................',
    '............................',
  ],
  {
    o: '#8eb6d9',
    M: '#f5de8a',
    h: '#fffbeb',
    s: '#a9cce8',
    t: '#f5de8a',
  },
  { width: 42, height: 42, className: 'px-celestial px-moon' }
);

// 44×28 crisp pixel raincloud with fine slender droplets
export const PIXEL_RAINCLOUD = gridToSvg(
  [
    '..............ooooooo.......................',
    '............oohhhhhhhoo.....................',
    '...........ohhwwwwwwwhho....................',
    '..........ohwwwwwwwwwwhho....ooooo..........',
    '.........ohwwwwwwwwwwwwwho.oohhhhoo.........',
    '.....oooohwwwwwwwwwwwwwwwwhhwwwwwwho........',
    '....ohhhwwwwwwwwwwwwwwwwwwwwwwwwwwwho.......',
    '...ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhoo....',
    '..ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwhho...',
    '.ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo..',
    'ohwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    'owwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwo',
    'owmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmwo',
    'osmmmwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwmmmso',
    'osssmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssso',
    '.osssssssssssssssssssssssssssssssssssssssso.',
    '..osssssssssssssssssssssssssssssssssssssso..',
    '...oooooooooooooooooooooooooooooooooooooo...',
    '............................................',
    '..........d.........d.........d.............',
    '.........dd........dd........dd.............',
    '.........d.........d.........d..............',
    '............................................',
    '..............d.........d.........d.........',
    '.............dd........dd........dd.........',
    '.............d.........d.........d..........',
    '............................................',
    '............................................',
  ],
  {
    ...CLOUD_PALETTE,
    d: 'var(--sl-color-accent-high)',
  },
  { width: 88, height: 56, className: 'px-raincloud' }
);

/* High-res 32×20 mini pixel cloud-and-log emblem */
export const PIXEL_MINI_BADGE = gridToSvg(
  [
    '..........ooooooo...............',
    '........oowwwwwwwwo.............',
    '.......owwwwwwwwwwwwo...........',
    '......owwwwwwwwwwwwwwwoo........',
    '....oowwwwwwwwwwwwwwwwwwwo......',
    '...owwwwwwwwwwwwwwwwwwwwwwo.....',
    '..owwwwwwwwwwwwwwwwwwwwwwwwwo...',
    '.owwwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    '.owwwwwwwwwwwwwwwwwwwwwwwwwwwwo.',
    'owwmmwwwwwwwwwwwwwwwwwwwwwwwwmwo',
    'owmmkkkkkkkkkkkkkkkkkkwwwwwmmmwo',
    'owmklllllkhhhhhhhhhhhhkwwwsssswo',
    'owkllrrllkbbbbhbbbbbbbkwwssssso.',
    'okllrrrrlkbbbbbhbbbbbbksssssso..',
    'oklrrccrrkbbbbbbddbbbbkssssso...',
    'okllrrrrlkddddddddddddkooooo....',
    '.okllrrllkddddddddddddk.........',
    '..oklllllkddddddddddddk.........',
    '...kkkkkkkkkkkkkkkkkkk..........',
    '................................',
  ],
  {
    o: '#3c688f',
    w: '#ffffff',
    m: '#e6f3fd',
    s: '#b6dbf7',
    k: '#5e361c',
    l: '#f7e1b8',
    r: '#cc9052',
    c: '#804a26',
    h: '#c78550',
    b: '#9d5d32',
    d: '#7c4623',
  },
  { width: 32, height: 20, className: 'px-mini-badge' }
);

/* ── Razor-Sharp 1px-Outline Pixel Cumulus Crowns (72×11 @ 1:1 CSS px) ── */
const CROWN_PALETTE: Palette = {
  o: 'var(--cloud-edge)',
  f: 'var(--cloud-fill)',
};

export const CLOUD_CROWNS = [
  gridToSvg(
    [
      '...................ooooooooooo..........................................',
      '.................oofffffffffffoo........................................',
      '................offfffffffffffffo.......................................',
      '...............offfffffffffffffffo......ooooooo.........................',
      '..............offfffffffffffffffffoo..oofffffffoo.......................',
      '.......oooooooffffffffffffffffffffffoofffffffffffoo.....................',
      '.....ooffffffffffffffffffffffffffffffffffffffffffffo....................',
      '....offfffffffffffffffffffffffffffffffffffffffffffffoo..................',
      '...offffffffffffffffffffffffffffffffffffffffffffffffffo.................',
      '..offffffffffffffffffffffffffffffffffffffffffffffffffffo................',
      '.offffffffffffffffffffffffffffffffffffffffffffffffffffffo...............',
    ],
    CROWN_PALETTE,
    { width: 72, height: 11, className: 'px-cloud-crown' }
  ),
  gridToSvg(
    [
      '...............................oooooooooo...............................',
      '.............................ooffffffffffoo.............................',
      '............................offffffffffffffo............................',
      '...............ooooooo.....offffffffffffffffo...........................',
      '.............oofffffffoo..offffffffffffffffffooo........................',
      '............offfffffffffooffffffffffffffffffffffoo......................',
      '........ooooffffffffffffffffffffffffffffffffffffffo.....................',
      '......oofffffffffffffffffffffffffffffffffffffffffffoo...................',
      '.....offfffffffffffffffffffffffffffffffffffffffffffffo..................',
      '....offfffffffffffffffffffffffffffffffffffffffffffffffo.................',
      '...offfffffffffffffffffffffffffffffffffffffffffffffffffo................',
    ],
    CROWN_PALETTE,
    { width: 72, height: 11, className: 'px-cloud-crown' }
  ),
  gridToSvg(
    [
      '.........................................ooooooooo......................',
      '.......................................oofffffffffoo....................',
      '......................................offfffffffffffo...................',
      '......................ooooooo........offfffffffffffffo..................',
      '....................oofffffffoo....oofffffffffffffffffoo................',
      '...................offfffffffffoooofffffffffffffffffffffo...............',
      '...............ooooffffffffffffffffffffffffffffffffffffffo..............',
      '.............oofffffffffffffffffffffffffffffffffffffffffffo.............',
      '............offffffffffffffffffffffffffffffffffffffffffffffo............',
      '...........offffffffffffffffffffffffffffffffffffffffffffffffo...........',
      '..........offffffffffffffffffffffffffffffffffffffffffffffffffo..........',
    ],
    CROWN_PALETTE,
    { width: 72, height: 11, className: 'px-cloud-crown' }
  ),
];

/* ── High-Res 1px-Line Weather-Zone Sprites (28×20 @ 1:1 CSS px) ── */
export const WEATHER_ZONES: Record<'fair' | 'fog' | 'storm', string> = {
  // Crisp sun peeking behind a fine-line cumulus puff
  fair: gridToSvg(
    [
      '...................y........',
      '..............y....y....y...',
      '...............y.......y....',
      '.................yyyyy......',
      '................yyyyyyy.....',
      '........oooooo..yyyyyyy..yy.',
      '......oowwwwwwooyyyyyyy.....',
      '.....owwwwwwwwwwoyyyyyy.....',
      '....owwwwwwwwwwwwoyyyy......',
      '..oowwwwwwwwwwwwwwwo........',
      '.owwwwwwwwwwwwwwwwwwo.......',
      'owwwwwwwwwwwwwwwwwwwwo......',
      'owwwwwwwwwwwwwwwwwwwwwo.....',
      'owwwwwwwwwwwwwwwwwwwwwwo....',
      'owsssssssssssssssssssswo....',
      '.osssssssssssssssssssso.....',
      '..oooooooooooooooooooo......',
      '............................',
      '............................',
      '............................',
    ],
    {
      y: '#eab338',
      o: 'var(--front-fair)',
      w: 'var(--fl-surface)',
      s: 'var(--front-fair-tint)',
    },
    { width: 28, height: 20, className: 'px-weather-icon' }
  ),
  // Crisp fog cloud over slender mist layers
  fog: gridToSvg(
    [
      '............................',
      '........oooooo..............',
      '......oowwwwwwoo............',
      '.....owwwwwwwwwwoo..........',
      '...oowwwwwwwwwwwwwwo........',
      '..owwwwwwwwwwwwwwwwwwo......',
      '.owwwwwwwwwwwwwwwwwwwwo.....',
      'owwwwwwwwwwwwwwwwwwwwwwo....',
      'owsssssssssssssssssssswo....',
      '.oooooooooooooooooooooo.....',
      '............................',
      '..mmmmmmmmmmmmmmmm..........',
      '............................',
      '......mmmmmmmmmmmmmmmmmm....',
      '............................',
      '....mmmmmmmmmmmmmm..........',
      '............................',
      '............................',
      '............................',
      '............................',
    ],
    {
      o: 'var(--front-fog)',
      w: 'var(--fl-surface)',
      s: 'var(--front-fog-tint)',
      m: 'var(--front-fog)',
    },
    { width: 28, height: 20, className: 'px-weather-icon' }
  ),
  // Crisp storm cloud with slender golden pixel bolt
  storm: gridToSvg(
    [
      '........oooooo..............',
      '......oowwwwwwoo............',
      '.....owwwwwwwwwwoo..........',
      '...oowwwwwwwwwwwwwwo........',
      '..owwwwwwwwwwwwwwwwwwo......',
      '.owwwwwwwwwwwwwwwwwwwwo.....',
      'owwwwwwwwwwwwwwwwwwwwwwo....',
      'owsssssssssssssssssssswo....',
      '.oooooooooooooooooooooo.....',
      '...........zzz..............',
      '..........zzz...............',
      '.........zzz................',
      '........zzzzzz..............',
      '...........zz...............',
      '..........zz................',
      '.........zz.................',
      '........z...................',
      '............................',
      '............................',
      '............................',
    ],
    {
      o: 'var(--front-storm)',
      w: 'var(--fl-surface)',
      s: 'var(--front-storm-tint)',
      z: '#eab338',
    },
    { width: 28, height: 20, className: 'px-weather-icon' }
  ),
};
