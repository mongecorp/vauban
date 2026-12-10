// Every pair of colour tokens that must stay legible, checked in both modes against its WCAG
// minimum: node contrast.mjs <styles.css> <foreground:background:minimum,...>
import { readFileSync } from 'node:fs';

const [stylesheet, pairsArgument] = process.argv.slice(2);
const css = readFileSync(stylesheet, 'utf8');

/** The `--name: oklch(L C H)` tokens a block declares. */
function tokensOf(selector) {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) {
    return {};
  }
  const block = css.slice(start, css.indexOf('}', start));
  const tokens = {};
  for (const [, name, l, c, h] of block.matchAll(
    /--([a-z-]+):\s*oklch\(\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*\)/g,
  )) {
    tokens[name] = [Number(l), Number(c), Number(h)];
  }
  return tokens;
}

/** An OKLCH colour's relative luminance, through linear sRGB, clipped to its gamut. */
function luminance([lightness, chroma, hue]) {
  const a = chroma * Math.cos((hue * Math.PI) / 180);
  const b = chroma * Math.sin((hue * Math.PI) / 180);
  const l = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const clip = (channel) => Math.min(1, Math.max(0, channel));
  const red = clip(4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s);
  const green = clip(-1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s);
  const blue = clip(-0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s);
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

function contrast(first, second) {
  const [lighter, darker] = [luminance(first), luminance(second)].sort((x, y) => y - x);
  return (lighter + 0.05) / (darker + 0.05);
}

const light = tokensOf(':root');
const modes = { light, dark: { ...light, ...tokensOf(':root.dark') } };
const pairs = pairsArgument.split(',').map((pair) => {
  const [foreground, background, minimum] = pair.split(':');
  return { foreground, background, minimum: Number(minimum) };
});

let failures = 0;
for (const [mode, tokens] of Object.entries(modes)) {
  for (const { foreground, background, minimum } of pairs) {
    if (!tokens[foreground] || !tokens[background]) {
      console.log(`FAIL ${mode}: ${foreground} or ${background} is not an oklch token`);
      failures += 1;
      continue;
    }
    const ratio = contrast(tokens[foreground], tokens[background]);
    const said = `${mode}: ${foreground} on ${background} ${ratio.toFixed(2)}:1`;
    if (ratio < minimum) {
      console.log(`FAIL ${said}, below ${minimum}:1`);
      failures += 1;
    } else {
      console.log(`ok   ${said}`);
    }
  }
}
process.exit(failures > 0 ? 1 : 0);
