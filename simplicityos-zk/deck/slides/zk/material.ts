// Material saved for slides, not yet on a page. Only what Matthew asks for goes on a page.

// What the co-signer can see, per level (Matthew, 2026-11-05: "save this table so it can go into a slide
// later, and we can show how our demo is useful"). Wording as agreed in the session.
export const VISIBILITY = {
  columns: ['', 'Co-signer sees the program or app?', 'Sees the VTXOs and transaction?', "Can link a user's coins?"],
  rows: [
    {
      level: 'Today (SimplicityOS)',
      program: 'yes, the full program and every rule',
      tx: 'yes',
      link: 'yes',
    },
    {
      level: 'Level 1: app-blind universal verifier',
      program: 'no: every coin runs the same verifier, and the app is hidden behind a salted commitment',
      tx: 'yes',
      link: 'partly: it still sees coins, amounts and timing',
    },
    {
      level: 'Level 2: blind signing',
      program: 'no',
      tx: 'no: it signs a blinded challenge',
      link: 'mostly not. The open question is whether its own key share still identifies the coin, which needs rerandomised keys',
    },
    {
      level: 'Ark server (unchanged)',
      program: 'n/a',
      tx: 'yes, as always',
      link: 'yes, as always',
    },
  ],
} as const;
