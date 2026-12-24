import { icon } from './shared.ts'

// Axonometric projection shared by the lid, the cooling slots and the indicator strip.
export function router() {
  const antennas = [
    [270, 185, -9],
    [374, 218, -4],
    [477, 251, 4],
    [579, 284, 10],
  ]
  const tile = (glyph: string, x: number, y: number, turn: number, size: number) => `
    <g transform="translate(${x} ${y}) rotate(${turn}) scale(${size})">
    <rect x="-34" y="-26" width="68" height="68" rx="21" fill="#0b956c" opacity=".19" filter="url(#soft)"/>
    <rect x="-34" y="-31" width="68" height="68" rx="20" style="fill:var(--r-tile-base,#b0e2d4)"/>
    <rect x="-34" y="-34" width="68" height="68" rx="20" fill="url(#glass)" style="stroke:var(--r-tile-stroke,#ffffff)" stroke-width="2"/>
    <g transform="translate(-18 -18) scale(1.5)" style="color:var(--r-tile-icon,#007253)">${icon(glyph)}</g></g>`
  return `<svg class="router" viewBox="0 0 730 540" aria-hidden="true" fill="none">
    <defs>
      <linearGradient id="lid" x2=".28" y2="1">
        <stop style="stop-color:var(--r-lid-a,#edf6f5)"/><stop offset=".46" style="stop-color:var(--r-lid-b,#ffffff)"/><stop offset="1" style="stop-color:var(--r-lid-c,#f3faf9)"/>
      </linearGradient>
      <linearGradient id="shell">
        <stop style="stop-color:var(--r-shell-a,#d6e4e2)"/><stop offset=".036" style="stop-color:var(--r-shell-b,#f6fbfb)"/><stop offset=".48" style="stop-color:var(--r-lid-a,#eaf1f1)"/>
        <stop offset=".62" style="stop-color:var(--r-shell-a,#e3eceb)"/><stop offset=".66" style="stop-color:var(--r-lid-a,#edf6f6)"/><stop offset=".7" style="stop-color:var(--r-shell-c,#bdcfce)"/>
        <stop offset=".77" style="stop-color:var(--r-shell-d,#afc4c3)"/><stop offset=".962" style="stop-color:var(--r-shell-a,#d1dfdd)"/><stop offset="1" style="stop-color:var(--r-shell-c,#b5c9c5)"/>
      </linearGradient>
      <linearGradient id="rod">
        <stop style="stop-color:var(--r-shell-a,#d0dedc)"/><stop offset=".09" style="stop-color:var(--r-lid-b,#ffffff)"/><stop offset=".36" style="stop-color:var(--r-shell-b,#f7fbfb)"/>
        <stop offset=".68" style="stop-color:var(--r-lid-a,#dfebea)"/><stop offset=".73" style="stop-color:var(--r-shell-c,#c1d3d1)"/><stop offset="1" style="stop-color:var(--r-shell-d,#a6bfb9)"/>
      </linearGradient>
      <linearGradient id="glass" x2=".6" y2="1"><stop style="stop-color:var(--r-glass-a,#ffffff)"/><stop offset="1" style="stop-color:var(--r-glass-b,#e7fbf4)"/></linearGradient>
      <filter id="soft" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="10"/></filter>
      <filter id="blur" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="25"/></filter>
      <filter id="led"><feGaussianBlur stdDeviation="2"/></filter>
      <pattern id="mesh" width="76" height="38" patternUnits="userSpaceOnUse">
        <path d="M0 0 76 38M76 0 0 38" stroke="currentColor" opacity=".17" stroke-width=".8"/>
        <circle cx="38" cy="19" r="1.6" fill="currentColor" opacity=".4"/>
      </pattern>
      <radialGradient id="fade"><stop offset=".46" stop-color="white"/><stop offset="1" stop-color="white" stop-opacity="0"/></radialGradient>
      <mask id="edges"><ellipse cx="366" cy="313" rx="480" ry="257" fill="url(#fade)"/></mask>
      <path id="plate" d="M107 262 237 178Q258 165 284 173L578 267Q616 279 591 295L455 383Q435 396 403 386L111 292Q78 281 107 262Z"/>
      <path id="routes" d="M221 252 100 213Q85 208 85 194V155M210 330 113 392Q101 400 118 406L186 428M565 274 671 204Q681 198 681 190V160M495 391 589 422Q601 426 613 418L666 384V339"/>
    </defs>
    <rect x="-140" y="50" width="1020" height="530" fill="url(#mesh)" mask="url(#edges)"/>
    <use href="#routes" class="traces" stroke="currentColor" stroke-width="2.1" stroke-dasharray="4 6" stroke-linecap="round"/>
    <use href="#plate" transform="translate(3 88)" fill="#006551" opacity=".21" filter="url(#blur)"/>
    <use href="#plate" transform="translate(0 66)" fill="#0b5c50" opacity=".28" filter="url(#soft)"/>
    <use href="#plate" transform="translate(16 67) scale(.955)" style="fill:var(--r-shell-d,#819a96)"/>
    ${antennas
      .map(
        ([x, y, r]) => `<g transform="translate(${x} ${y}) rotate(${r})">
      <rect x="-10" y="-35" width="20" height="42" rx="8" fill="url(#rod)"/>
      <path d="M-13 -33 -10 -162Q-10 -168 -4 -169L4 -170Q11 -169 11 -164L14 -34Q14 -28 9 -26L-7 -26Q-13 -27 -13 -33Z" fill="url(#rod)" stroke="#92b9b4" stroke-opacity=".35"/>
      <path d="M-9 -162Q-9 -168 -3 -168L4 -169" style="stroke:var(--r-tile-stroke,#ffffff)" stroke-width="2" stroke-linecap="round" opacity=".7"/>
      <path d="M-12 -42Q0 -38 13 -42" style="stroke:var(--r-vent,#b3c8c6)" stroke-width="1.4"/>
    </g>`,
      )
      .join('')}
    <path d="M94 277 94 324Q94 337 111 343L403 437Q435 447 455 434L591 346Q604 338 603 326V280Z" fill="url(#shell)"/>
    <path d="M94 314Q94 326 111 332L403 426Q435 436 455 423L591 335Q604 327 603 316" stroke="#789b96" stroke-width="1.3" opacity=".55"/>
    <path d="M95 316Q95 328 111 334L403 428Q435 438 455 425L591 337Q604 329 603 318" style="stroke:var(--r-tile-stroke,#ffffff)" opacity=".5"/>
    <g transform="matrix(1 -.647 0 1 467 390)">
    ${Array.from({ length: 24 }, (_, i) => `<rect x="${i * 4.8}" width="2.55" height="23" rx="1.2" style="fill:var(--r-side-vent,#78918f)"/>`).join('')}
    </g>
    <use href="#plate" fill="url(#lid)" style="stroke:var(--r-tile-stroke,#ffffff)" stroke-width="2"/>
    <g transform="matrix(.947 .304 -.8 .52 260 180)">
    ${Array.from({ length: 53 }, (_, i) => `<rect x="${i * 6.3}" y="1" width="3" height="${i % 2 ? 14 : 20}" rx="1.5" style="fill:var(--r-vent,#c2d3d1)"/>`).join('')}
    </g>
    <g transform="matrix(.96 .307 -.76 .525 306 240)">
      <image href="/assets/mark.svg" width="39" height="39"/>
      <text x="47" y="29" style="fill:var(--r-text,#56736d)" font-size="27" letter-spacing="-1.4" font-weight="750">ZTEPlus</text>
    </g>
    <g transform="matrix(1 .321 0 1 129 317)">
    ${[0, 1, 2, 3, 4].map((i) => `<circle cx="${i * 16}" r="4" fill="#39f8af" filter="url(#led)"/><circle cx="${i * 16}" r="2.6" fill="#00be87"/>`).join('')}
    <rect x="233" y="-3" width="35" height="6" fill="#cad9d7" rx="3"/><rect x="235" y="-1" width="31" height="2" fill="#25c398" rx="1"/>
    </g>
    ${tile('wifi', 85, 139, -9, 1.1)}
    ${tile('cpu', 681, 151, 8, 0.95)}
    ${tile('blocks', 190, 436, -8, 0.91)}
    ${tile('shield-check', 666, 328, 9, 1.04)}
  </svg>`
}
