/**
 * 浅色 / 深色 / 随机主题的读写与应用（两个前端共用）。
 *
 * 默认主题是**浅色**（项目此前的「跟随系统、兜底深色」会让不同机器观感不一致）。
 * 随机主题不是乱配颜色：用 HSL 约束在人类视觉上舒服的区间——
 * 低饱和度的底色 + 互补/邻近色相的强调色 + 足够对比度的文字，
 * 并随机选择浅色或深色作为基底。每次点击「随机」用新种子重新生成，
 * 刷新页面则复用已保存的种子，避免每次加载都跳色。
 */

export type ThemeMode = 'light' | 'dark' | 'random';

const STORAGE_KEY = 'truesight.theme';
const SEED_KEY = 'truesight.theme.seed';

/** 随机主题会覆盖的变量；切回固定主题时必须清空，否则会残留上一次的配色。 */
const RANDOM_VARS: readonly string[] = [
  '--bg',
  '--bg-gradient',
  '--panel',
  '--panel-soft',
  '--panel-border',
  '--panel-border-strong',
  '--text',
  '--muted',
  '--accent',
  '--accent-strong',
  '--accent-soft',
  '--accent-border',
  '--accent-shadow',
  '--accent-focus',
  '--on-accent',
  '--brand-mark-text',
  '--brand-accent-2',
  '--danger',
  '--warning',
  '--ok',
  '--risk-high',
  '--shadow',
  '--page-glow',
  '--panel-bg',
  '--sidebar-bg',
  '--input-bg',
  '--thead-bg',
  '--disclosure-bg',
  '--ghost-bg',
  '--ghost-hover-bg',
  '--badge-bg',
  '--notice-bg',
  '--row-border',
  '--row-hover',
  '--track-bg',
  '--scrollbar-thumb',
  '--toggle-off-bg',
  '--toggle-off-knob',
];

/** 读取用户偏好（不写回 localStorage）。默认浅色。 */
export function preferredTheme(): ThemeMode {
  try {
    const saved = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'random') return saved;
  } catch {
    // 隐私模式下 localStorage 可能不可用：使用默认浅色。
  }
  return 'light';
}

interface ApplyOptions {
  /** 随机主题是否重新抽一组配色（点击「随机」按钮时为 true）。 */
  regenerate?: boolean;
  /** 是否把模式写回 localStorage（启动初始化时不写）。 */
  persist?: boolean;
}

/** 应用主题并记住用户选择。 */
export function applyTheme(theme: ThemeMode, options: ApplyOptions = {}): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;

  if (theme === 'random') {
    const seed = options.regenerate ? newSeed() : readSeed() ?? newSeed();
    storeSeed(seed);
    const palette = buildPalette(seed);
    root.dataset.theme = palette.base;
    root.style.colorScheme = palette.base;
    for (const name of RANDOM_VARS) root.style.removeProperty(name);
    for (const [name, value] of Object.entries(palette.vars)) {
      root.style.setProperty(name, value);
    }
  } else {
    for (const name of RANDOM_VARS) root.style.removeProperty(name);
    root.style.removeProperty('color-scheme');
    root.dataset.theme = theme;
  }

  if (options.persist !== false) {
    try {
      globalThis.localStorage?.setItem(STORAGE_KEY, theme);
    } catch {
      // 存不住偏好不是错误：当前页面仍然立即生效。
    }
  }
}

/**
 * 启动期初始化（在挂载 Vue 之前调用，避免先闪一下固定主题）。
 *
 * 注意：这里**不**写回模式，避免把「默认浅色」固化成静态值；
 * 随机主题会复用已保存的种子，因此刷新不会换色。
 */
export function initTheme(): ThemeMode {
  const theme = preferredTheme();
  applyTheme(theme, { persist: false });
  return theme;
}

// ---------------------------------------------------------------------------
// 随机配色
// ---------------------------------------------------------------------------

function newSeed(): number {
  try {
    const buffer = new Uint32Array(1);
    globalThis.crypto?.getRandomValues(buffer);
    return buffer[0] >>> 0;
  } catch {
    return Math.floor(Math.random() * 0xffffffff) >>> 0;
  }
}

function readSeed(): number | null {
  try {
    const raw = globalThis.localStorage?.getItem(SEED_KEY);
    const value = Number(raw);
    return Number.isFinite(value) && value > 0 ? Math.floor(value) : null;
  } catch {
    return null;
  }
}

function storeSeed(seed: number): void {
  try {
    globalThis.localStorage?.setItem(SEED_KEY, String(seed));
  } catch {
    // 存不住种子只会导致刷新后换色，不影响功能。
  }
}

/** mulberry32：短小、确定性的 PRNG；同一个种子永远得到同一套配色。 */
function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), 1 | state);
    value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}

function hsl(hue: number, saturation: number, lightness: number, alpha?: number): string {
  const h = Math.round((hue % 360 + 360) % 360);
  const s = Math.round(saturation);
  const l = Math.round(lightness * 10) / 10;
  if (alpha === undefined) return `hsl(${h} ${s}% ${l}%)`;
  return `hsl(${h} ${s}% ${l}% / ${Math.round(alpha * 100) / 100})`;
}

interface Palette {
  base: 'light' | 'dark';
  vars: Record<string, string>;
}

/** 强调色与底色的色相偏移：邻近 / 互补 / 分裂互补 / 三角，观感差异更明显。 */
function pickAccentOffset(rand: () => number): number {
  const schemes = [
    () => 15 + rand() * 45,
    () => 65 + rand() * 55,
    () => 120 + rand() * 60,
    () => 175 + rand() * 65,
    () => 240 + rand() * 60,
    () => 300 + rand() * 50,
  ];
  return schemes[Math.floor(rand() * schemes.length)]();
}

function rgbChannels(hue: number, saturation: number, lightness: number): [number, number, number] {
  const h = (((hue % 360) + 360) % 360) / 60;
  const s = saturation / 100;
  const l = lightness / 100;
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs((h % 2) - 1));
  const m = l - c / 2;
  const rgb =
    h < 1
      ? [c, x, 0]
      : h < 2
        ? [x, c, 0]
        : h < 3
          ? [0, c, x]
          : h < 4
            ? [0, x, c]
            : h < 5
              ? [x, 0, c]
              : [c, 0, x];
  return rgb.map((value) => (value + m) * 255) as [number, number, number];
}

/** 相对亮度（WCAG 2.x）：用来判断强调色在底色上是否够清晰。 */
function luminance(hue: number, saturation: number, lightness: number): number {
  const [r, g, b] = rgbChannels(hue, saturation, lightness).map((value) => {
    const channel = value / 255;
    return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  }) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(first: number, second: number): number {
  const lighter = Math.max(first, second);
  const darker = Math.min(first, second);
  return (lighter + 0.05) / (darker + 0.05);
}

/**
 * 反推强调色亮度，保证两件事同时成立：
 * 作为文字对背景 ≥ 4.5:1；作为按钮底色时白字（或深色字）仍有 ≥ 3:1。
 */
function readableAccentLightness(
  hue: number,
  saturation: number,
  backgroundLuminance: number,
  base: 'light' | 'dark',
  rand: () => number,
): number {
  if (base === 'light') {
    let lightness = 30 + rand() * 10;
    while (
      lightness > 22 &&
      (contrastRatio(luminance(hue, saturation, lightness), backgroundLuminance) < 4.5 ||
        luminance(hue, saturation, lightness) > 0.3)
    ) {
      lightness -= 1;
    }
    return lightness;
  }
  let lightness = 58 + rand() * 14;
  while (
    lightness < 88 &&
    contrastRatio(luminance(hue, saturation, lightness), backgroundLuminance) < 4.5
  ) {
    lightness += 1;
  }
  return lightness;
}

/**
 * 生成「好看」的随机配色。
 *
 * 约束（不是随便随机）：
 * * 底色用低饱和度的同一色相，避免脏色；底色、边框、次要文字的明度也各自小幅随机；
 * * 强调色与底色的色相关系随机（邻近 / 互补 / 分裂互补 / 三角），
 *   否则每次点「随机」只是换色相、观感雷同；
 * * 强调色亮度按 WCAG 对比度反推，保证浅底当文字与按钮上的白字都够清晰；
 * * 文字与底色始终保持在可读范围（浅底深字 / 深底浅字）；
 * * 危险/警告/成功等语义色只做轻微随机，保持「红=危险」的直觉。
 */
function buildPalette(seed: number): Palette {
  const rand = mulberry32(seed);
  const base: 'light' | 'dark' = rand() < 0.62 ? 'light' : 'dark';
  const baseHue = Math.round(rand() * 360);
  const accentHue = (baseHue + pickAccentOffset(rand)) % 360;
  const secondHue = (accentHue + 14 + Math.round(rand() * 46)) % 360;
  const baseSat = 18 + Math.round(rand() * 20);
  const accentSat = 55 + Math.round(rand() * 20);
  const tint = 0.035 + rand() * 0.035;
  //: 约三成概率生成「渐变主题」：底色、面板、侧栏使用多段渐变，
  //: 但仍保持与纯色主题相同的明度区间，确保文字对比度不下降。
  const gradient = rand() < 0.32;
  const gradientHue = (baseHue + 20 + Math.round(rand() * 90)) % 360;
  const gradientAngle = 105 + Math.round(rand() * 90);

  if (base === 'light') {
    const bgLight = 94.5 + rand() * 2.5;
    const accentLight = readableAccentLightness(
      accentHue,
      accentSat,
      luminance(baseHue, baseSat, bgLight),
      'light',
      rand,
    );
    const textLight = 13 + Math.round(rand() * 5);
    const mutedLight = 41 + Math.round(rand() * 7);
    const borderLight = 82 + Math.round(rand() * 7);
    const vars: Record<string, string> = {
        '--bg': hsl(baseHue, baseSat, bgLight),
        '--panel': hsl(baseHue, baseSat + 6, Math.min(99.4, bgLight + 3.2)),
        '--panel-soft': hsl(baseHue, baseSat, Math.min(98.6, bgLight + 1.4)),
        '--panel-border': hsl(baseHue, baseSat - 2, borderLight),
        '--panel-border-strong': hsl(baseHue, baseSat - 4, 70 + Math.round(rand() * 8)),
        '--text': hsl(baseHue, 32, textLight),
        '--muted': hsl(baseHue, 14, mutedLight),
        '--accent': hsl(accentHue, accentSat, accentLight),
        '--accent-strong': hsl(secondHue, accentSat + 4, Math.max(22, accentLight - 5)),
        '--accent-soft': hsl(accentHue, accentSat, accentLight, 0.1),
        '--accent-border': hsl(accentHue, accentSat, accentLight, 0.34),
        '--accent-shadow': hsl(accentHue, accentSat, accentLight, 0.2),
        '--accent-focus': hsl(accentHue, accentSat, accentLight, 0.14),
        '--on-accent': '#ffffff',
        '--brand-mark-text': '#ffffff',
        '--brand-accent-2': hsl(secondHue, accentSat, Math.max(28, accentLight - 3)),
        '--danger': hsl(0, 68, 40 + Math.round(rand() * 5)),
        '--warning': hsl(34, 82, 31 + Math.round(rand() * 5)),
        '--ok': hsl(158, 66, 27 + Math.round(rand() * 5)),
        '--risk-high': hsl(18, 78, 36 + Math.round(rand() * 5)),
        '--shadow': `0 10px 26px ${hsl(baseHue, 40, 20, 0.1)}`,
        '--page-glow': [
          `radial-gradient(900px 480px at 12% -10%, ${hsl(accentHue, accentSat, accentLight, 0.1)}, transparent 60%)`,
          `radial-gradient(800px 420px at 92% 0%, ${hsl(secondHue, accentSat, accentLight, 0.07)}, transparent 55%)`,
        ].join(', '),
        '--panel-bg': `linear-gradient(180deg, ${hsl(baseHue, baseSat + 8, 99.5)}, ${hsl(baseHue, baseSat, Math.min(98.2, bgLight + 1.5))})`,
        '--sidebar-bg': hsl(baseHue, baseSat + 6, Math.min(99.2, bgLight + 3.2), 0.88),
        '--input-bg': hsl(baseHue, baseSat + 4, 99.6),
        '--thead-bg': hsl(baseHue, baseSat, Math.max(90, bgLight - 2.6)),
        '--disclosure-bg': hsl(baseHue, baseSat, Math.max(93, bgLight + 0.5)),
        '--ghost-bg': hsl(baseHue, baseSat + 4, 99.4),
        '--ghost-hover-bg': hsl(accentHue, accentSat, accentLight, 0.08),
        '--badge-bg': hsl(baseHue, 26, 20, tint),
        '--notice-bg': hsl(accentHue, accentSat, accentLight, 0.06),
        '--row-border': hsl(baseHue, baseSat - 4, borderLight + 4),
        '--row-hover': hsl(accentHue, accentSat, accentLight, 0.045),
        '--track-bg': hsl(baseHue, baseSat - 4, Math.max(88, bgLight - 4.2)),
        '--scrollbar-thumb': hsl(baseHue, baseSat - 6, 74 + Math.round(rand() * 8)),
        '--toggle-off-bg': hsl(baseHue, baseSat - 4, 85 + Math.round(rand() * 6)),
        '--toggle-off-knob': hsl(baseHue, 12, 58 + Math.round(rand() * 5)),
    };
    if (gradient) {
      vars['--bg-gradient'] = [
        `linear-gradient(${gradientAngle}deg`,
        hsl(baseHue, baseSat, bgLight) + ',',
        hsl(gradientHue, baseSat + 6, Math.max(90, bgLight - 2.4)) + ',',
        hsl(accentHue, accentSat, Math.min(99, bgLight + 1)) + ')',
      ].join(' ');
      vars['--panel-bg'] =
        `linear-gradient(160deg, ${hsl(baseHue, baseSat + 8, 99.4)}, ` +
        `${hsl(gradientHue, baseSat + 4, Math.min(97.5, bgLight - 0.8))}, ` +
        `${hsl(accentHue, accentSat, Math.min(99, bgLight + 2))})`;
      vars['--sidebar-bg'] =
        `linear-gradient(180deg, ${hsl(baseHue, baseSat + 6, Math.min(99.2, bgLight + 3.2), 0.94)}, ` +
        `${hsl(gradientHue, baseSat + 2, Math.max(90, bgLight - 1), 0.9)})`;
    }
    return { base, vars };
  }

  const bgLight = 7 + rand() * 3.5;
  const accentLight = readableAccentLightness(
    accentHue,
    accentSat + 8,
    luminance(baseHue, baseSat + 8, bgLight),
    'dark',
    rand,
  );
  const textLight = 90 + Math.round(rand() * 4);
  const mutedLight = 58 + Math.round(rand() * 8);
  const borderLight = 20 + Math.round(rand() * 6);
  const vars: Record<string, string> = {
      '--bg': hsl(baseHue, baseSat + 8, bgLight),
      '--panel': hsl(baseHue, baseSat + 4, bgLight + 4.5),
      '--panel-soft': hsl(baseHue, baseSat + 6, bgLight + 2),
      '--panel-border': hsl(baseHue, baseSat - 2, borderLight),
      '--panel-border-strong': hsl(baseHue, baseSat - 4, 33 + Math.round(rand() * 6)),
      '--text': hsl(baseHue, 22, textLight),
      '--muted': hsl(baseHue, 14, mutedLight),
      '--accent': hsl(accentHue, accentSat + 8, accentLight),
      '--accent-strong': hsl(secondHue, accentSat + 10, Math.min(86, accentLight + 5)),
      '--accent-soft': hsl(accentHue, accentSat + 8, accentLight, 0.14),
      '--accent-border': hsl(accentHue, accentSat + 8, accentLight, 0.4),
      '--accent-shadow': hsl(accentHue, accentSat + 8, accentLight, 0.26),
      '--accent-focus': hsl(accentHue, accentSat + 8, accentLight, 0.16),
      '--on-accent': hsl(baseHue, 50, 8),
      '--brand-mark-text': hsl(baseHue, 50, 7),
      '--brand-accent-2': hsl(secondHue, accentSat + 10, Math.min(88, accentLight + 8)),
      '--danger': hsl(0, 74, 66 + Math.round(rand() * 5)),
      '--warning': hsl(42, 88, 62 + Math.round(rand() * 5)),
      '--ok': hsl(158, 62, 53 + Math.round(rand() * 5)),
      '--risk-high': hsl(24, 86, 60 + Math.round(rand() * 5)),
      '--shadow': `0 12px 32px ${hsl(220, 45, 3, 0.32)}`,
      '--page-glow': [
        `radial-gradient(900px 480px at 12% -10%, ${hsl(accentHue, accentSat + 8, accentLight, 0.14)}, transparent 60%)`,
        `radial-gradient(800px 420px at 92% 0%, ${hsl(secondHue, accentSat + 6, accentLight, 0.09)}, transparent 55%)`,
      ].join(', '),
      '--panel-bg': `linear-gradient(180deg, ${hsl(baseHue, baseSat + 4, bgLight + 10, 0.62)}, ${hsl(baseHue, baseSat + 6, bgLight + 4, 0.92)})`,
      '--sidebar-bg': hsl(baseHue, baseSat + 8, bgLight, 0.8),
      '--input-bg': hsl(baseHue, baseSat + 8, bgLight + 1.2),
      '--thead-bg': hsl(baseHue, baseSat + 6, bgLight + 3),
      '--disclosure-bg': hsl(baseHue, baseSat + 4, bgLight + 3.5, 0.6),
      '--ghost-bg': hsl(baseHue, 20, 80, 0.045),
      '--ghost-hover-bg': hsl(baseHue, 20, 80, 0.1),
      '--badge-bg': hsl(baseHue, 20, 80, 0.06),
      '--notice-bg': hsl(accentHue, accentSat + 8, accentLight, 0.07),
      '--row-border': hsl(baseHue, baseSat - 4, Math.max(18, borderLight + 16), 0.5),
      '--row-hover': hsl(accentHue, accentSat + 8, accentLight, 0.05),
      '--track-bg': hsl(baseHue, baseSat + 8, bgLight + 1.8),
      '--scrollbar-thumb': hsl(baseHue, baseSat - 4, borderLight + 10),
      '--toggle-off-bg': hsl(baseHue, baseSat - 2, Math.max(14, borderLight - 2)),
      '--toggle-off-knob': hsl(baseHue, 12, 58 + Math.round(rand() * 5)),
  };
  if (gradient) {
    vars['--bg-gradient'] =
      `linear-gradient(${gradientAngle}deg, ${hsl(baseHue, baseSat + 8, bgLight)}, ` +
      `${hsl(gradientHue, baseSat + 6, Math.max(4, bgLight - 2))}, ` +
      `${hsl(accentHue, accentSat + 8, Math.max(6, bgLight + 2))})`;
    vars['--panel-bg'] =
      `linear-gradient(160deg, ${hsl(baseHue, baseSat + 4, bgLight + 10, 0.62)}, ` +
      `${hsl(gradientHue, baseSat + 4, bgLight + 6, 0.8)}, ` +
      `${hsl(accentHue, accentSat + 8, Math.max(8, bgLight + 3), 0.7)})`;
    vars['--sidebar-bg'] =
      `linear-gradient(180deg, ${hsl(baseHue, baseSat + 8, bgLight, 0.88)}, ` +
      `${hsl(gradientHue, baseSat + 4, Math.max(4, bgLight - 1), 0.8)})`;
  }
  return { base, vars };
}

export interface BurstParticle {
  id: number;
  style: Record<string, string>;
}

let burstSequence = 0;

/**
 * 「随机」按钮点击时四散的微量彩色粒子。
 *
 * 角度均匀打散、距离与色相随机，尺寸控制在 5–8px：
 * 在侧栏的小按钮旁也能看清，但仍然只是点缀而不是烟花；
 * 颜色不跟随主题，这样在任意配色下都能看出「换了一套新颜色」。
 */
export function randomBurstParticles(count = 8): BurstParticle[] {
  return Array.from({ length: count }, () => {
    const angle = Math.random() * Math.PI * 2;
    const distance = 16 + Math.random() * 26;
    const size = 5 + Math.random() * 3;
    return {
      id: ++burstSequence,
      style: {
        width: `${size.toFixed(1)}px`,
        height: `${size.toFixed(1)}px`,
        '--dx': `${(Math.cos(angle) * distance).toFixed(1)}px`,
        '--dy': `${(Math.sin(angle) * distance * 0.8 - 6).toFixed(1)}px`,
        '--particle-color': `hsl(${Math.floor(Math.random() * 360)} 82% 64%)`,
        animationDelay: `${Math.round(Math.random() * 70)}ms`,
      },
    };
  });
}
