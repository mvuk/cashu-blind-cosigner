import { type Page, type SlideMeta, Step, Steps, useIsActivePage } from '@open-slide/core';
import { type ReactNode, useEffect, useState } from 'react';
import dmSansLatin from './assets/fonts/dm-sans-latin-opsz-normal.woff2';
import dmSansLatinExt from './assets/fonts/dm-sans-latin-ext-opsz-normal.woff2';
import seinfeld1 from './assets/seinfeld-1.jpg';
import seinfeld2 from './assets/seinfeld-2.jpg';
import groth16Repo from './assets/simple-groth16-repo.png';
import kurbatov from './assets/kurbatov.jpg'; // his btc++ speaker photo, from https://btcpp.dev/whois/mjthatch

// simplicityos-zk deck. Builds on Christian Lewe's SimplicityOS architecture, as in the Seoul deck
// ("Architecture of SimplicityOS 🌸"): stock Ark server, Bark client with the SimplicityOS plugin, and a
// co-signer (OS core → SimplicityOS engine → libsimplicity kernel). Here the co-signer checks a Groth16
// proof (BlockstreamResearch simple-groth16).
// Look: the same as the Seoul deck (DM Sans, white, black + grey). Only what Matthew asks for goes on a page.
// Saved material for later slides: ./material.ts.
// Preamble (Matthew, 2026-11-06): recap → Seinfeld → SHRINCS → mjthatch highlighted → simple-groth16 repo → architecture.

const FONT = '"DM Sans", system-ui, sans-serif';
const fontFace = (url: string, range: string) => `@font-face{font-family:'DM Sans';font-style:normal;font-display:block;font-weight:100 1000;src:url(${url}) format('woff2-variations');unicode-range:${range}}`;
const FONTS = fontFace(dmSansLatin, 'U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+0304,U+0308,U+0329,U+2000-206F,U+20AC,U+2122,U+2191,U+2193,U+2212,U+2215,U+FEFF,U+FFFD')
  + fontFace(dmSansLatinExt, 'U+0100-02BA,U+02BD-02C5,U+02C7-02CC,U+02CE-02D7,U+02DD-02FF,U+0304,U+0308,U+0329,U+1D00-1DBF,U+1E00-1E9F,U+1EF2-1EFF,U+2020,U+20A0-20AB,U+20AD-20C0,U+2113,U+2C60-2C7F,U+A720-A7FF');
const INK = '#060606';
const PINK = '#ffe3f1';
const YELLOW = '#ffe14d';
const MONO = '"DM Mono", ui-monospace, monospace';

const White = ({ children }: { children?: ReactNode }) => (
  <div style={{ width: '100%', height: '100%', background: '#ffffff', fontFamily: FONT, color: INK, position: 'relative', overflow: 'hidden', fontVariationSettings: "'opsz' 14" }}>
    <style>{FONTS}</style>
    {children}
  </div>
);

// Helpers from the Seoul deck: a text slide, flat boxes with thin grey borders, connector lines
const TextSlide = ({ title, children, bodyTop = 250 }: { title: string; children?: ReactNode; bodyTop?: number }) => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>{title}</div>
    {children && <div style={{ position: 'absolute', left: 84, top: bodyTop, right: 84, fontSize: 44, color: '#5b5b5b', lineHeight: 1.5 }}>{children}</div>}
  </White>
);
const BOX = { grey: '#eeeeee', line: '#666666', peach: '#fce5cd' };
const Box = ({ x, y, w, h, fill, children, dashed = false, size = 40 }: { x: number; y: number; w: number; h: number; fill: string; children?: ReactNode; dashed?: boolean; size?: number }) => (
  <div style={{ position: 'absolute', left: x, top: y, width: w, height: h, background: fill, border: `2px ${dashed ? 'dashed' : 'solid'} ${BOX.line}`,
    display: 'grid', placeItems: 'center', textAlign: 'center', fontSize: size, color: INK, boxSizing: 'border-box', lineHeight: 1.2 }}>{children}</div>
);
const Lines = ({ d }: { d: string[] }) => (
  <svg width="1920" height="1080" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
    {d.map((p, i) => <path key={i} d={p} fill="none" stroke={BOX.line} strokeWidth="2" />)}
  </svg>
);
const Mono = ({ children }: { children: ReactNode }) => <span style={{ fontFamily: MONO }}>{children}</span>;

// Opens the deck (the placeholder title slide was removed, Matthew 2026-11-06): the title centred on the page
const Recap: Page = () => (
  <White>
    <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>
      Recap! Yesterday at Bitcoin++
    </div>
  </White>
);

// From the Seoul deck: two stills from the video, and the quote line
const SEINFELD_QUOTE = 'SHRINCS gets you 548 bytes statefully, but what if the signer loses state?';
const Seinfeld: Page = () => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}><span style={{ whiteSpace: 'nowrap' }}>Bitcoin++</span> Seoul, Seinfeld edition</div>
    <img src={seinfeld1} alt="" style={{ position: 'absolute', left: 84, top: 270, width: 860, borderRadius: 8 }} />
    <img src={seinfeld2} alt="" style={{ position: 'absolute', left: 976, top: 270, width: 860, borderRadius: 8 }} />
    <div style={{ position: 'absolute', left: 84, right: 84, top: 830, fontSize: 40, color: INK, fontStyle: 'italic' }}>“{SEINFELD_QUOTE}”</div>
  </White>
);

// From the Seoul deck: SimplicityOS SHRINCS, the shrincs-signer demo from shepherd-demos.
// Code: demos/shrincs-signer/simplicity/shrincs_vault.simf (comments and #include trimmed). DEMO.md / REPORT.md §5.
// Authors as in shepherd-demos CONTRIBUTORS.md. mjthatch also wrote simple-groth16 (git log of ~/simple-groth16).
const SHRINCS_CODE = `fn main() {
    let msg: u256 = witness::MSG;
    let sig: Either<UXMSSSignature, SPHINCSSignature> = witness::SIG;
    let root_part: u128 = witness::ROOT_PART;
    match sig {
        Left(u: UXMSSSignature) => {
            let (_, _, idx): UXMSSSignature = u;
            assert!(jet::eq_32(idx, param::Q));
        },
        Right(s: SPHINCSSignature) => {},
    };
    shrincs_verify((msg, (param::PK_SEED, param::PK_ROOT), sig, root_part));
}`;
const ShrincsSlide = ({ highlight = false, children }: { highlight?: boolean; children?: ReactNode }) => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>SimplicityOS SHRINCS (Post-Quantum Ark?)</div>

    {/* the program */}
    <div style={{ position: 'absolute', left: 84, top: 262, fontSize: 26, color: '#5b5b5b' }}>
      <span style={{ fontFamily: MONO, color: INK }}>shrincs_vault.simf</span> · SimplicityHL
    </div>
    <pre style={{ position: 'absolute', left: 84, top: 310, width: 880, margin: 0, padding: '26px 28px', boxSizing: 'border-box', background: '#f6f6f6',
      border: '1px solid #dcdcdc', fontFamily: MONO, fontSize: 18, lineHeight: 1.6, color: INK, whiteSpace: 'pre' }}>{SHRINCS_CODE}</pre>
    <div style={{ position: 'absolute', left: 84, top: 750, fontSize: 24, color: INK }}>
      Authors: <b>
        <span style={highlight ? { background: YELLOW, boxShadow: `0 0 0 8px ${YELLOW}`, borderRadius: 2 } : undefined}>mjthatch</span>
        {' · curious.vi · Kurbatov Dmytrii'}
      </b>
    </div>
    <div style={{ position: 'absolute', left: 84, top: 800, width: 880, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 18 }}>
      <div style={{ padding: '16px 20px', border: `2px solid ${BOX.line}`, background: '#fff', fontSize: 24, color: INK }}><b>Stateful</b> · UXMSS<br /><span style={{ color: '#5b5b5b' }}>small, up to 190 signatures</span></div>
      <div style={{ padding: '16px 20px', border: `2px solid ${BOX.line}`, background: '#fff', fontSize: 24, color: INK }}><b>Stateless</b> · SPHINCS+-style<br /><span style={{ color: '#5b5b5b' }}>bigger, the break-glass key</span></div>
    </div>

    {/* how a spend goes through */}
    <Lines d={['M 1400 400 L 1400 470', 'M 1400 610 L 1400 680']} />
    <Box x={1100} y={290} w={600} h={110} fill={BOX.grey} size={30}>Bark client · a spend</Box>
    <div style={{ position: 'absolute', left: 1420, top: 418, fontSize: 22, color: '#5b5b5b' }}>+ a SHRINCS signature over its outputs</div>
    <Box x={1100} y={470} w={600} h={140} fill={PINK} size={30}>SimplicityOS 🌸 co-signer<br /><span style={{ fontSize: 24, color: '#5b5b5b' }}>runs shrincs_vault.simf</span></Box>
    <div style={{ position: 'absolute', left: 1420, top: 628, fontSize: 22, color: '#5b5b5b' }}>signs only if it verifies</div>
    <Box x={1100} y={680} w={600} h={110} fill={BOX.grey} size={30}>Ark server (captaind)</Box>

    <div style={{ position: 'absolute', left: 84, top: 920, fontSize: 40, color: '#5b5b5b' }}>Anything that runs on Simplicity can now be used on Bark.</div>
    {children}
  </White>
);
const Shrincs: Page = () => <ShrincsSlide />;

// The same slide, mjthatch highlighted; on a click, a popover pointing at the name (wording: Matthew).
// mjthatch = Oleksandr Kurbatov, Blockstream Research: https://btcpp.dev/whois/mjthatch (btc++ Seoul 2026 speaker,
// "Silent Payments for Multiparty Wallets").
const ShrincsAuthor: Page = () => (
  <ShrincsSlide highlight>
    <Steps>
      <Step><div>
        <div style={{ position: 'absolute', left: 150, top: 502, height: 176, boxSizing: 'border-box', padding: '0 30px 0 40px', display: 'flex', alignItems: 'center', gap: 28,
          background: '#ffffff', border: `3px solid ${INK}`, borderRadius: 18, boxShadow: '0 18px 48px rgba(0,0,0,0.22)', fontSize: 44, fontWeight: 600, color: INK, whiteSpace: 'nowrap' }}>
          He is actually here! That's Oleksandr Kurbatov 🇺🇦
          <img src={kurbatov} alt="" style={{ width: 120, height: 120, borderRadius: '50%', objectFit: 'cover', border: `2px solid ${BOX.line}` }} />
        </div>
        {/* the pointer, from the popover down to the highlighted name */}
        <svg width="1920" height="1080" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
          <path d="M 196 678 L 222 738 L 248 678" fill="#ffffff" stroke={INK} strokeWidth="3" strokeLinejoin="round" />
          <path d="M 199 676 H 245" stroke="#ffffff" strokeWidth="6" />
        </svg>
      </div></Step>
    </Steps>
  </ShrincsSlide>
);

// His repo: BlockstreamResearch/simple-groth16, screenshot of github.com, 2026-11-06
const Groth16Repo: Page = () => (
  <White>
    <img src={groth16Repo} alt="" style={{ position: 'absolute', left: 160, top: 40, width: 1600, border: '1px solid #dcdcdc', borderRadius: 8 }} />
  </White>
);

// From the Seoul deck: Architecture of SimplicityOS. Sources: shepherd OS-DESIGN.md (§1, §2, §4, §5) and the
// shepherd-simplicityos README. To be refined for this project.
const Tier = ({ x, y, w, h, fill, title, sub, size = 32 }: { x: number; y: number; w: number; h: number; fill: string; title: ReactNode; sub?: ReactNode; size?: number }) => (
  <Box x={x} y={y} w={w} h={h} fill={fill} size={size}>
    <div>{title}{sub && <div style={{ fontSize: 24, color: '#5b5b5b', marginTop: 6 }}>{sub}</div>}</div>
  </Box>
);
const SimplicityArch: Page = () => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>Architecture of SimplicityOS 🌸</div>
    {/* 3 × 3: columns at x 84 / 684 / 1324, rows at y 240 / 470 / 700 (200 tall) */}
    <Lines d={[
      'M 264 440 V 700',                        // Ark server (bottom) ↔ stock Bark client
      'M 560 440 V 820 H 684',                  // Ark server (bottom) ↔ SimplicityOS Bark client: straight down, then right
      'M 934 670 V 700',                        // SimplicityHL ↔ the SimplicityOS plugin
    ]} />
    <Tier x={84} y={240} w={540} h={200} fill={BOX.grey} title="Ark server (captaind)" sub="stock" />
    <Tier x={84} y={700} w={360} h={200} fill={BOX.grey} title="Bark client" sub="stock" />
    <Tier x={684} y={470} w={500} h={200} fill={PINK} title="SimplicityHL" sub={<>the rules, compiled to a Simplicity program<br /><span style={{ whiteSpace: 'nowrap', fontSize: 21 }}>libraries: <Mono>SimplicityHL</Mono> · <Mono>rust-simplicity</Mono></span></>} />

    {/* Bark client with the SimplicityOS plugin on top */}
    <div style={{ position: 'absolute', left: 684, top: 700, width: 500, height: 200, background: BOX.grey, border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }}>
      <div style={{ height: 70, background: '#f9c6de', borderBottom: `2px solid ${BOX.line}`, display: 'grid', placeItems: 'center', fontSize: 28, color: INK }}>SimplicityOS 🌸 plugin</div>
      <div style={{ height: 126, display: 'grid', placeItems: 'center', textAlign: 'center', fontSize: 32, color: INK }}>
        <div>Bark client<div style={{ fontSize: 24, color: '#5b5b5b', marginTop: 6 }}>program VTXOs</div></div>
      </div>
    </div>

    {/* the co-signer, the whole right column */}
    <div style={{ position: 'absolute', left: 1324, top: 240, width: 512, height: 660, background: '#fafafa', border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }}>
      <div style={{ textAlign: 'center', fontSize: 34, fontWeight: 700, color: INK, marginTop: 18 }}>Co-signer</div>
    </div>
    <Tier x={1354} y={310} w={452} h={140} fill={BOX.grey} size={30} title="OS core" sub={<>builds the Ark view<br />signs only on accept</>} />
    <Tier x={1354} y={470} w={452} h={140} fill={PINK} size={30} title="SimplicityOS 🌸 engine" sub="checks spends against the program" />
    <Tier x={1354} y={630} w={452} h={160} fill="#f7d9e8" size={30} title="libsimplicity (C)" sub={<>the kernel: Bitcoin jets,<br />static cost bound, no keys, no I/O</>} />
    <Lines d={['M 1580 450 V 470', 'M 1580 610 V 630']} />

    {/* the plugin ↔ the co-signer */}
    <svg width="1920" height="1080" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
      <defs><marker id="arch" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill={INK} /></marker></defs>
      <path d="M 1186 718 H 1318" stroke={INK} strokeWidth="3" markerEnd="url(#arch)" />
      <path d="M 1322 752 H 1190" stroke={INK} strokeWidth="3" markerEnd="url(#arch)" />
    </svg>
    <div style={{ position: 'absolute', left: 1196, top: 682, fontSize: 22, color: '#3b3b3b' }}>① spend</div>
    <div style={{ position: 'absolute', left: 1196, top: 760, fontSize: 22, color: '#3b3b3b' }}>② signature</div>

  </White>
);

// The same architecture, blinded (level 2). Sources: level2-blind/README.md (protocol table, "The co-signer sees …
// It never sees …"), level2-blind/circuit/blind_policy.circom (computes m from the hidden tx, then R', e and c = e + β),
// level2-blind/cosign.py, README.md (level 2 row), simple-groth16 README ("SNARK verifiers written in Simplicity …
// The proof is made with snarkjs for a circom … circuit"). No SimplicityHL in this project: the rules are the circuit,
// and the Simplicity program is the generated verifier. Steps ①–④ follow the protocol table.
// Unchanged parts are faded; new or changed parts carry the yellow marker (the same yellow as the mjthatch highlight).
const Faded = ({ children }: { children: ReactNode }) => <div style={{ opacity: 0.35 }}>{children}</div>;
const Mark = ({ children }: { children: ReactNode }) => <span style={{ background: YELLOW, boxShadow: `0 0 0 3px ${YELLOW}`, color: INK }}>{children}</span>;
const NEW_FILL = '#fff4b8';
const Arrow = ({ d, dashed = false }: { d: string; dashed?: boolean }) => (
  <path d={d} fill="none" stroke={INK} strokeWidth="3" strokeDasharray={dashed ? '8 6' : undefined} markerEnd="url(#archb)" />
);
const Label = ({ x, y, children }: { x: number; y: number; children: ReactNode }) => (
  <div style={{ position: 'absolute', left: x, top: y, fontSize: 22, whiteSpace: 'nowrap' }}><Mark>{children}</Mark></div>
);
const SimplicityArchBlind: Page = () => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>Architecture of SimplicityOS 🌸, blinded</div>
    <div style={{ position: 'absolute', right: 84, top: 196, fontSize: 24, color: '#5b5b5b' }}><Mark>yellow</Mark>&nbsp; new or changed</div>
    <Faded>
      <Lines d={['M 264 440 V 700', 'M 560 440 V 820 H 684']} />
      <Tier x={84} y={240} w={540} h={200} fill={BOX.grey} title="Ark server (captaind)" sub="stock" />
      <Tier x={84} y={700} w={360} h={200} fill={BOX.grey} title="Bark client" sub="stock" />
    </Faded>

    {/* new: the rules are a ZK circuit, run on the client; it computes c and proves it */}
    <Tier x={684} y={240} w={500} h={200} fill={NEW_FILL} title="ZK circuit, on the client"
      sub={<>the rules, kept private (<Mono>circom</Mono>)<br />computes c from the hidden transaction<br />and proves it follows the rules</>} />
    {/* changed: the Simplicity program is the universal verifier, no longer the rules */}
    <Tier x={684} y={470} w={500} h={200} fill={PINK} title={<Mark><Mono>simple-groth16</Mono> verifier</Mark>}
      sub={<><span style={{ textDecoration: 'line-through' }}>the rules, in SimplicityHL</span><br />one universal Groth16 verifier, in Simplicity</>} />
    <Lines d={['M 934 670 V 700']} />

    {/* Bark client with the SimplicityOS plugin on top: the transaction stays here */}
    <div style={{ position: 'absolute', left: 684, top: 700, width: 500, height: 200, background: BOX.grey, border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }}>
      <div style={{ height: 70, background: '#f9c6de', borderBottom: `2px solid ${BOX.line}`, display: 'grid', placeItems: 'center', fontSize: 28, color: INK }}>SimplicityOS 🌸 plugin</div>
      <div style={{ height: 126, display: 'grid', placeItems: 'center', textAlign: 'center', fontSize: 32, color: INK }}>
        <div>Bark client<div style={{ fontSize: 24, color: '#5b5b5b', marginTop: 10, lineHeight: 1.5 }}><Mark>the transaction stays here</Mark><br /><Mark>④ unblinds s into a normal signature</Mark></div></div>
      </div>
    </div>

    {/* the co-signer */}
    <div style={{ position: 'absolute', left: 1324, top: 240, width: 512, height: 660, background: '#fafafa', border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }}>
      <div style={{ textAlign: 'center', fontSize: 34, fontWeight: 700, color: INK, marginTop: 18 }}>Co-signer 🕶️</div>
    </div>
    <Tier x={1354} y={316} w={452} h={176} fill={BOX.grey} size={30} title="OS core"
      sub={<div style={{ lineHeight: 1.5 }}><span style={{ textDecoration: 'line-through' }}>builds the Ark view</span><br /><Mark>builds a blind view from (c, R)</Mark><br /><Mark>signs blind</Mark></div>} />
    <Tier x={1354} y={506} w={452} h={118} fill={PINK} size={30} title="SimplicityOS 🌸 engine"
      sub={<div style={{ lineHeight: 1.5 }}><Mark>runs the verifier: checks the proof</Mark></div>} />
    <Lines d={['M 1580 492 V 506']} />
    <Faded>
      <Lines d={['M 1580 624 V 638']} />
      <Tier x={1354} y={638} w={452} h={152} fill="#f7d9e8" size={30} title="libsimplicity (C)" sub={<>the kernel: Bitcoin jets,<br />static cost bound, no keys, no I/O</>} />
    </Faded>

    {/* the messages, in protocol order */}
    <svg width="1920" height="1080" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
      <defs><marker id="archb" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill={INK} /></marker></defs>
      <Arrow d="M 1322 760 H 1190" />          {/* ① R: co-signer → client */}
      <Arrow d="M 1186 340 H 1318" />          {/* ② c + proof: out of the circuit → co-signer */}
      <Arrow d="M 1322 830 H 1190" />          {/* ③ s: co-signer → client */}
      <Arrow d="M 934 442 V 466" dashed />     {/* the circuit's verifying key is built into the verifier */}
    </svg>
    <Label x={1196} y={724}>① R</Label>
    <Label x={1196} y={302}>② c + proof</Label>
    <Label x={1196} y={794}>③ s</Label>
    <Label x={950} y={441}>its verifying key</Label>

    {/* what the co-signer sees, and what it never sees (level2-blind/README.md) */}
    <div style={{ position: 'absolute', left: 84, top: 940, fontSize: 32, color: INK }}>
      👀 Sees: R, c, s, the proof and the program
    </div>
    <div style={{ position: 'absolute', left: 84, top: 990, fontSize: 32, color: INK }}>
      🕶️ Never sees: the transaction, m, R′ or s′
    </div>
  </White>
);

// What the co-signer can see. Wording verbatim from ~/simplicityos-zk/VISIBILITY.md (2026-11-06).
const SEE_COLUMNS = [
  'Can the co-signer see the program code?',
  'Can the co-signer see the VTXOs and their amounts?',
  'Does the co-signer know payment destinations and amounts?',
  'Can the co-signer link signatures to payments?',
];
// the bracketed part of a row label: regular weight, smaller
const Aside = ({ children }: { children: ReactNode }) => <span style={{ fontSize: 26, fontWeight: 400 }}>{children}</span>;
const GREEN_SOFT = '#e6f4ea';
const SEE_ROWS: { label: ReactNode; fill: string; cellFill?: string; cells: [string, ReactNode][] }[] = [
  {
    label: <>SimplicityOS 🌸<br /><Aside>(standard co-signing)</Aside></>,
    fill: '#ffffff',
    cells: [
      ['Yes', 'the full Simplicity program, every rule, the witness'],
      ['Yes', 'the full Ark view (transaction, prevouts, values)'],
      ['Yes', null],
      ['Yes', 'it saw every transaction it signed'],
    ],
  },
  {
    label: <>SimplicityOS 🌸<br /><Aside>(blind co-signing with <span style={{ whiteSpace: 'nowrap' }}><Mono>simple-groth16</Mono></span> ZK)</Aside></>,
    fill: '#ffffff',
    cellFill: GREEN_SOFT,
    cells: [
      ['No', 'one universal verifier for every app, plus a salted commitment'],
      ['No', <>it sees a blind view (<Mono>OP_RETURN c ‖ R</Mono>), not the transaction</>],
      ['No', null],
      ['No', 'the blinding makes every pairing equally consistent'],
    ],
  },
];
const CoSignerSees: Page = () => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>What the Simplicity co-signer can see</div>
    <div style={{ position: 'absolute', left: 84, right: 84, top: 270, display: 'grid', gridTemplateColumns: '330px repeat(4, 1fr)',
      borderTop: `2px solid ${BOX.line}`, borderLeft: `2px solid ${BOX.line}` }}>
      {['', ...SEE_COLUMNS].map((c, i) => (
        <div key={`h${i}`} style={{ padding: '22px 22px', background: BOX.grey, fontSize: 26, fontWeight: 700, lineHeight: 1.3,
          borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>{c}</div>
      ))}
      {SEE_ROWS.map((r, ri) => [
        <div key={`l${ri}`} style={{ padding: '26px 22px', background: r.fill, fontSize: 32, fontWeight: 700, lineHeight: 1.25,
          borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>{r.label}</div>,
        ...r.cells.map(([yn, why], ci) => (
          <div key={`c${ri}-${ci}`} style={{ padding: '26px 22px', background: r.cellFill ?? r.fill, fontSize: 26, color: '#5b5b5b', lineHeight: 1.35,
            borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>
            <div style={{ fontSize: 38, fontWeight: 700, color: INK, marginBottom: why ? 8 : 0 }}>{yn} {yn === 'Yes' ? '👀' : '🕶️'}</div>
            {why}
          </div>
        )),
      ])}
    </div>
  </White>
);

// Bark plugin comparison (Matthew, 2026-11-06): rows and marks as he gave them.
const CMP_COLUMNS = ['Covenant emulation?', 'Cashu mint support?', 'ZK blinded co-signing?'];
const CMP_ROWS: { name: string; cells: string[] }[] = [
  { name: 'SaplingOS 🌱', cells: ['✅', '⚠️', '❌'] },
  { name: 'SimplicityOS 🌸', cells: ['✅', '✅✅', '✅'] },
  { name: 'BithovenOS 🎼', cells: ['✅', '✅ partial', '❌'] },
];
const PluginCompare: Page = () => (
  <White>
    <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>Bark plugin comparison</div>
    <div style={{ position: 'absolute', left: 84, right: 84, top: 290, display: 'grid', gridTemplateColumns: '440px repeat(3, 1fr)',
      borderTop: `2px solid ${BOX.line}`, borderLeft: `2px solid ${BOX.line}` }}>
      {['', ...CMP_COLUMNS].map((c, i) => (
        <div key={`h${i}`} style={{ padding: '26px 26px', background: BOX.grey, fontSize: 32, fontWeight: 700,
          borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>{c}</div>
      ))}
      {CMP_ROWS.map((r, ri) => [
        <div key={`n${ri}`} style={{ padding: '34px 26px', fontSize: 40, fontWeight: 700,
          borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>{r.name}</div>,
        ...r.cells.map((v, ci) => (
          <div key={`v${ri}-${ci}`} style={{ padding: '34px 26px', fontSize: 40, display: 'flex', alignItems: 'center',
            borderRight: `2px solid ${BOX.line}`, borderBottom: `2px solid ${BOX.line}` }}>{v}</div>
        )),
      ])}
    </div>
  </White>
);

// The demo (Matthew, 2026-11-06). The scene: left the Ark server; centre the stack, Bark client at the bottom,
// SimplicityOS 🌸 holding the ZK circuit (yellow), the Cashu mint on top; right the co-signer.
// ▶ Play: everything except the ZK circuit fades right down, then one sequence runs over the greyed scene:
// ① R (co-signer → client), ② c + proof (out of the ZK circuit → co-signer), ③ s (co-signer → client).
const LILAC = '#d9d2e9';
const DIM = 0.12;
// the reserve's VTXOs and the mint's liabilities, as the Seoul deck's example (reserves exactly cover 1,000,000 sat)
const DEMO_VTXOS: [string, string][] = [['VTXO A', '500,000 sat'], ['VTXO B', '300,000 sat'], ['VTXO C', '200,000 sat']];
const DEMO_STEPS = ['dim', 'R', 'proof', 's', 'end'];
const DEMO_MS = [900, 1400, 1400, 1400];

const Fly = ({ from, to, children }: { from: [number, number]; to: [number, number]; children: ReactNode }) => (
  <div style={{ position: 'absolute', left: from[0], top: from[1], padding: '8px 18px', background: YELLOW, border: `2px solid ${INK}`, borderRadius: 8,
    fontSize: 28, fontWeight: 700, whiteSpace: 'nowrap', zIndex: 5, animation: 'zkfly 1.1s ease-in-out forwards',
    ['--dx' as string]: `${to[0] - from[0]}px`, ['--dy' as string]: `${to[1] - from[1]}px` }}>{children}</div>
);

const DemoScene: Page = () => {
  const active = useIsActivePage();
  const [step, setStep] = useState(-1);                   // -1: the still scene
  useEffect(() => { if (!active) setStep(-1); }, [active]);
  useEffect(() => {
    if (step < 0 || step >= DEMO_STEPS.length - 1) return;
    const t = setTimeout(() => setStep(step + 1), DEMO_MS[step]);
    return () => clearTimeout(t);
  }, [step]);
  const name = step >= 0 ? DEMO_STEPS[step] : '';
  return (
    <White>
      <style>{'@keyframes zkfly{from{transform:translate(0,0)}to{transform:translate(var(--dx),var(--dy))}} @keyframes zklit{from{box-shadow:0 0 0 0 #f07ab4;background:#ffe3f1}to{box-shadow:0 0 0 14px #f07ab4;background:#f9c6de}}'}</style>
      <div style={{ position: 'absolute', left: 84, top: 96, fontSize: 76, fontWeight: 700, letterSpacing: '-0.01em' }}>Demo! Bark + ZK SimplicityOS + Cashu</div>

      {/* everything but the ZK circuit: fades right down on play */}
      <div style={{ position: 'absolute', inset: 0, opacity: step >= 0 ? DIM : 1, transition: 'opacity 0.8s ease' }}>
        <Lines d={['M 304 440 V 790 H 640']} />
        <svg width="1920" height="1080" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}>
          <defs><marker id="demo" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill={INK} /></marker></defs>
          <path d="M 1242 560 H 1374" stroke={INK} strokeWidth="3" markerEnd="url(#demo)" />
          <path d="M 1378 596 H 1246" stroke={INK} strokeWidth="3" markerEnd="url(#demo)" />
        </svg>
        <Box x={84} y={260} w={440} h={180} fill={BOX.grey} size={38}><div>Ark server<div style={{ fontSize: 26, color: '#5b5b5b', marginTop: 6 }}>captaind</div></div></Box>
        <Box x={640} y={250} w={600} h={170} fill={LILAC} size={40}>
          <div>Cashu mint<div style={{ fontSize: 28, color: '#3b3b3b', marginTop: 8 }}>Liabilities: 1,000,000 sat</div></div>
        </Box>
        <div style={{ position: 'absolute', left: 640, top: 420, width: 600, height: 230, background: PINK, border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }} />
        <div style={{ position: 'absolute', left: 640, top: 520, width: 600, height: 130, display: 'grid', placeItems: 'center', fontSize: 40, color: INK }}>SimplicityOS 🌸</div>
        <div style={{ position: 'absolute', left: 640, top: 650, width: 600, height: 230, background: BOX.grey, border: `2px solid ${BOX.line}`, boxSizing: 'border-box', paddingTop: 26 }}>
          <div style={{ fontSize: 40, color: INK, textAlign: 'center', marginBottom: 22 }}>Bark client</div>
          <div style={{ display: 'flex', gap: 18, justifyContent: 'center' }}>
            {DEMO_VTXOS.map(([n, v]) => (
              <div key={n} style={{ width: 170, padding: '12px 0', background: BOX.peach, border: `2px solid ${BOX.line}`, textAlign: 'center', fontSize: 24, color: INK, lineHeight: 1.3 }}>
                {n}<br />{v}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* the co-signer and its parts: always at full strength */}
      <div style={{ position: 'absolute', left: 1380, top: 250, width: 456, height: 630, background: '#fafafa', border: `2px solid ${BOX.line}`, boxSizing: 'border-box' }}>
        <div style={{ textAlign: 'center', fontSize: 34, fontWeight: 700, color: INK, marginTop: 18 }}>Co-signer 🕶️</div>
      </div>
      <Tier x={1408} y={330} w={400} h={150} fill={BOX.grey} size={30} title="OS core" sub={<>builds a blind view from (c, R)<br />signs blind</>} />
      <Tier x={1408} y={500} w={400} h={150} fill={PINK} size={30} title="SimplicityOS 🌸 engine" sub={<>runs the verifier:<br />checks the proof</>} />
      <Tier x={1408} y={670} w={400} h={180} fill="#f7d9e8" size={30} title="libsimplicity (C)" sub={<>the kernel: Bitcoin jets,<br />static cost bound, no keys, no I/O</>} />
      <Lines d={['M 1608 480 V 500', 'M 1608 650 V 670']} />

      {/* after the blind signature: the SimplicityOS program lights up pink and pulses */}
      {name === 'end' && (
        <div style={{ position: 'absolute', left: 640, top: 420, width: 600, height: 230, background: PINK, border: `2px solid ${BOX.line}`, boxSizing: 'border-box',
          display: 'grid', alignItems: 'end', justifyItems: 'center', paddingBottom: 42, fontSize: 40, color: INK, animation: 'zklit 1.1s ease-in-out infinite alternate' }}>
          SimplicityOS 🌸
        </div>
      )}
      {/* the ZK circuit: stays at full strength */}
      <Box x={662} y={436} w={556} h={84} fill={NEW_FILL} size={30}>ZK circuit</Box>

      {/* the sequence */}
      {name === 'R' && <Fly key="R" from={[1460, 380]} to={[1020, 560]}>① nonce R</Fly>}
      {name === 'proof' && <Fly key="p" from={[860, 450]} to={[1430, 380]}>② blinded challenge c + proof</Fly>}
      {name === 's' && <Fly key="s" from={[1460, 380]} to={[1020, 700]}>③ blind signature s</Fly>}

      <button onClick={() => setStep(0)}
        style={{ position: 'absolute', left: 84, top: 920, padding: '12px 30px', fontSize: 30, fontFamily: FONT, fontWeight: 700, color: INK,
          background: YELLOW, border: `2px solid ${INK}`, borderRadius: 10, cursor: 'pointer' }}>{step < 0 ? '▶ Play' : '↺ Replay'}</button>
    </White>
  );
};

export const meta: SlideMeta = { title: 'simplicityos-zk' };
export default [Recap, Seinfeld, Shrincs, ShrincsAuthor, Groth16Repo, SimplicityArch, SimplicityArchBlind, CoSignerSees, PluginCompare, DemoScene] satisfies Page[];
