// Every pair of colour tokens that must stay legible, checked in both modes, each mode on the
// tokens it declares itself, against its WCAG minimum or the ratio its accepted deviation records:
// node contrast.mjs <styles.css> <pairs> <deviations>
import { readFileSync } from 'node:fs';

const [stylesheet, pairsFile, deviationsFile] = process.argv.slice(2);
const css = readFileSync(stylesheet, 'utf8');

/** A file's lines split into fields, without blank lines or `#` comments. */
function rowsOf(file) {
  return readFileSync(file, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => line.split(/\s+/));
}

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

const modes = { light: tokensOf(':root'), dark: tokensOf(':root.dark') };
const pairs = rowsOf(pairsFile).map(([foreground, background, minimum]) => ({
  foreground,
  background,
  minimum: Number(minimum),
}));
const deviations = new Map(
  rowsOf(deviationsFile).map(([mode, foreground, background, ratio]) => [
    `${mode} ${foreground} ${background}`,
    Number(ratio),
  ]),
);

let failures = 0;
for (const [mode, tokens] of Object.entries(modes)) {
  for (const { foreground, background, minimum } of pairs) {
    if (!tokens[foreground] || !tokens[background]) {
      console.log(`FAIL ${mode}: ${foreground} or ${background} is not an oklch token of that mode`);
      failures += 1;
      continue;
    }
    const ratio = Math.floor(contrast(tokens[foreground], tokens[background]) * 100) / 100;
    const said = `${mode}: ${foreground} on ${background} ${ratio.toFixed(2)}:1`;
    const deviation = deviations.get(`${mode} ${foreground} ${background}`);
    if (ratio >= minimum) {
      console.log(`ok   ${said}`);
    } else if (deviation !== undefined && ratio >= deviation) {
      console.log(`ok   ${said}, an accepted deviation recorded at ${deviation.toFixed(2)}:1`);
    } else {
      const floor = deviation === undefined ? minimum : deviation;
      console.log(`FAIL ${said}, below ${floor}:1`);
      failures += 1;
    }
  }
}
process.exit(failures > 0 ? 1 : 0);
