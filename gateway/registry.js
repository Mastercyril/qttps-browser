// Name registry for *.q names. Records are signed with the registry ML-DSA-65 key.
// "anchor" is the hash that would be committed on QChain. In this build it is SIMULATED (status: "simulated-local"):
// nothing is written to a chain. A real anchor would store anchor.hash in a QChain transaction.
export const NAMES = {
  'nexus.q': { kind: 'site', owner: '13th Chamber LLC', title: 'Quantum Nexus' },
  '13thchamber.q': { kind: 'site', owner: '13th Chamber LLC', title: '13th Chamber LLC' },
  'about.q': { kind: 'site', owner: '13th Chamber LLC', title: 'About QTTPS' },
  // proxy: the gateway fetches this exact https origin on the client's behalf (allow-listed, GET only)
  'qsam.q': { kind: 'proxy', origin: 'https://qsam.13thchamberllc.com', owner: '13th Chamber LLC', title: 'QSAM hub (Quantum State Amplitude Modulation)' },
};
