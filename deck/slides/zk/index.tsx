import type { Page, SlideMeta } from '@open-slide/core';
import type { ReactNode } from 'react';
import arkLogo from './assets/ark-logo.png';
import dmSansLatin from './assets/fonts/dm-sans-latin-opsz-normal.woff2';
import dmSansLatinExt from './assets/fonts/dm-sans-latin-ext-opsz-normal.woff2';

// simplicityos-zk deck. Builds on Christian Lewe's SimplicityOS architecture, as in the Seoul deck
// ("Architecture of SimplicityOS 🌸"): stock Ark server, Bark client with the SimplicityOS plugin, and a
// co-signer (OS core → SimplicityOS engine → libsimplicity kernel). Here the co-signer checks a Groth16
// proof (BlockstreamResearch simple-groth16).
// Look: the same as the Seoul deck (DM Sans, white, black + grey). Only what Matthew asks for goes on a page.
// Saved material for later slides: ./material.ts.

const FONT = '"DM Sans", system-ui, sans-serif';
const fontFace = (url: string, range: string) => `@font-face{font-family:'DM Sans';font-style:normal;font-display:block;font-weight:100 1000;src:url(${url}) format('woff2-variations');unicode-range:${range}}`;
const FONTS = fontFace(dmSansLatin, 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD')
  + fontFace(dmSansLatinExt, 'U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF');
const INK = '#060606';

const White = ({ children }: { children?: ReactNode }) => (
  <div style={{ width: '100%', height: '100%', background: '#ffffff', fontFamily: FONT, color: INK, position: 'relative', overflow: 'hidden', fontVariationSettings: "'opsz' 14" }}>
    <style>{FONTS}</style>
    {children}
  </div>
);

// Placeholder title: the working name of the repo, until Matthew names the talk.
const Title: Page = () => (
  <White>
    <img src={arkLogo} alt="" style={{ position: 'absolute', left: 96, top: 150, width: 160 }} />
    <div style={{ position: 'absolute', left: 96, top: 440, fontSize: 104, fontWeight: 600, lineHeight: 0.93 }}>simplicityos-zk</div>
  </White>
);

export const meta: SlideMeta = { title: 'simplicityos-zk' };
export default [Title] satisfies Page[];
