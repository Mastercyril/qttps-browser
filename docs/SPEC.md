# QTTPS/1 — scheme specification

**QTTPS** (`qttps://`) is a URL scheme for the 13th Chamber / Quantum Nexus browser. It is **post-quantum cryptography on the ordinary internet**. It is **not** a hardware quantum internet: no photons, entanglement distribution or quantum channel is involved.

## 1. Addresses
`qttps://<name>.q/<path>?<query>` — `<name>.q` is resolved through the **name registry** (`gateway/registry.js`). Unknown names offer an explicit, clearly-labelled **https fallback** (not PQC).

## 2. Cryptographic suite (the audited base)
`X25519+ML-KEM-768 / ML-DSA-65 / HKDF-SHA256 / AES-256-GCM`

| Purpose | Algorithm | Library |
|---|---|---|
| Key exchange | hybrid X25519 (RFC 7748) + ML-KEM-768 (FIPS 203) | `@noble/curves`, `@noble/post-quantum` |
| Gateway identity + name records | ML-DSA-65 (FIPS 204) | `@noble/post-quantum` |
| KDF / MAC | HKDF-SHA256, HMAC-SHA256 | `@noble/hashes` |
| Record protection | AES-256-GCM | WebCrypto |

Security of a session depends only on this base. The 13th Chamber layers in §5 never replace it.

## 3. Handshake (one round trip + confirmation)
1. `GET ?op=hello` → server hello `{v, suite, dsaPub, x25519Pub, kemPub (ephemeral), ts, nonce, sig, token}`.
   `T = SHA-256(canonical(hello fields))`; `sig = ML-DSA-65.sign("qttps/1 hello\0"‖T)`. `token` is an AES-GCM-sealed blob carrying the ephemeral secret keys (stateless gateway, 60 s TTL).
2. Client verifies `sig`, pins the gateway's ML-DSA-65 fingerprint (TOFU; a changed key is rejected).
3. Client: ephemeral X25519 `cx`, `ss1 = X25519(cx, x25519Pub)`, `(ct, ss2) = ML-KEM-768.encaps(kemPub)`.
   `key = HKDF-SHA256(ikm = ss1‖ss2, salt = T‖SHA-256(cxPub‖ct), info = "qttps/1 session key"‖qsamTag, 32)`.
4. `POST ?op=handshake {token, cx, ct, cfin}`; `cfin = HMAC(key, "qttps/1 client finished\0"‖T)`. Server derives the same key, checks `cfin`, returns `sfin` and an AES-GCM-sealed session token. Client checks `sfin`.
5. `POST ?op=req {st, n, c}` — request `{name,path,method}` and the response `[len][meta json][body]` are AES-256-GCM encrypted (AAD `qttps/1 req` / `qttps/1 res`). Name records are ML-DSA-65-signed by the registry key and verified by the client.

The carrier is plain HTTPS to the gateway; QTTPS adds an end-to-end PQC layer inside it (path, name and page are not visible on the wire — tested).

## 4. Name registry and QChain anchor
Records `{name, kind: site|proxy, owner, origin?, gateway fingerprint, anchor}` signed with ML-DSA-65. `anchor = {chain:"QChain", status:"simulated-local", hash}`: the hash is what would be committed on QChain; **nothing is written on-chain in this release**. Proxy names may only fetch their registered https origin (GET only, 8 s, 4 MB).

## 5. 13th Chamber method layers (from Joseph's Google Drive documents)
Implemented in `core/q13.js`, tested in `tests/q13.test.js`. **All are classical simulation, scoring or domain separation; none contributes key entropy, and none contacts IBM hardware.**

| Method | Source document (Drive) | What it does here | Status |
|---|---|---|---|
| **QSAM** — Quantum State Amplitude Modulation (gravitational map `θᵢ=bᵢ·π/2+gᵢ·π/8`, `gᵢ=1/(wᵢ²+0.1)`, `wᵢ=(i+1)/n`) | `qsam.py` (id 1uvV1cLy…), `patent_spec.pdf` §B.1 | Encodes the first 128 bits of the public hello transcript hash into angles; SHA-256 of the angles → 16-byte **QSAM binding tag** appended to the HKDF `info`. Both sides compute it. | **Real code, real formula; security value = domain separation only** (input is public). Round-trip decode tested. |
| QSAM golden-ratio mapping `θ=(chunk·φ) mod 2π` | `patent_spec.pdf` §B.2 | `goldenAngles()` implemented and tested; not used in the key schedule. | Implemented, library only |
| **SCORE** — GEL weights 0.25/0.20/0.30/0.10/0.15 | `patent_spec.pdf` ¶0095 | Per-session GEL grade shown in the sidebar (crypto strength, layers verified, identity continuity, anchor status). | Heuristic indicator, **not a security proof**; the simulated anchor caps accuracy at 75 |
| **SCORE** — readout calibration-matrix inversion + Richardson ZNE | `13th_Chamber_Patent_Spec.pdf` §6.8 | Applied to the simulated CHSH test (`chshReport`). | Real algorithms on **simulated** noisy data |
| **CSHS/CHSH** Bell test with noise mitigation (Pauli twirl, dynamical decoupling, ZNE gate folding) | `patent_spec.pdf` Claim 4, ¶0012 | Simulated Bell-pair CHSH: ideal S=2√2, noisy ≈2.4, SCORE-corrected ≈2.7, +ZNE ≈2.81. Exposed at `?op=q13` and in the "13th Chamber layers" tab. Twirling/DD are described in the spec but the depolarizing model here folds them into one noise parameter. | **Simulated only** |
| **QEL** — Quantum Entanglement Layer (Bell state `|Φ+⟩`) | `13th_Chamber_Patent_Spec.pdf` §6.6, `patent_spec.pdf` ¶0097 | The simulated Bell register behind the CHSH test. | Simulated only |
| **ARQQ** — Fibonacci/Lucas → 1/√5 (3 % tolerance) and PI loop `ω=ω₀+Kp·e+Ki∫e` | `patent_spec.pdf` ¶0096, `13th_Chamber_Patent_Spec.pdf` §6.5 | Self-test (`F_n/L_n → 0.4472`) and a PI drift-control simulation shown in the layers tab. | Math real, drift **simulated** |
| **ESCORT** — 8 reasoning strategies | `patent_spec.pdf` ¶0094 | The Nexus assistant picks a strategy (`escortStrategy`) and states it. | Real, lightweight router |
| **ESCORT** — quality-map routing `Q(i,j)` | `13th_Chamber_Patent_Spec.pdf` §6.7.2 | `escortRoute()` ranks candidate gateways by error, latency, uptime, verification. | Implemented and tested; not yet wired to multi-gateway selection |
| **Q-SINK** (ML-KEM + ML-DSA + SPHINCS+ + BB84-inspired + "S-Corner") | `13th_Chamber_Patent_Spec.pdf` §6.3, §10 | The ML-KEM/ML-DSA parts are exactly the audited base used here. SPHINCS+ and BB84/S-Corner are **not** implemented. | Partly (ML-KEM/ML-DSA only) |
| QEL / `QSAM` IBM hardware runs, QRNG | patent specs | **Not used.** An optional real IBM Quantum QRNG would be added only on Joseph's request. | Not implemented |

Not adopted as claims: the specs cite figures such as "99.97 % absorption against quantum attacks" and "100 % security enhancement vs TLS 1.3". Those are not verified by this software and are not repeated as security claims. Also note the two documents define ESCORT/SCORE differently (reasoning/GEL scoring vs qubit routing/readout correction); both readings are implemented.

## 6. S-Corner — Joseph's protection method as a first-class layer
Source: `13th_Chamber_Patent_Spec.pdf` §10.2–10.3, Claims 20–22 (S-Corner Protocol: *BB84-derived symmetric keys + ML-KEM-encapsulated session tokens + ML-DSA-authenticated challenge-response*, with Q-SINK "dynamic key rotation"), and the tamper-evidence idea (QSAM-parameterised correlation fingerprint, accept/reject) in *April 10, 2025 IBM Kyoto Quantum-Cryptography Experiment* (Google Doc). Code: `core/scorner.js`, used in `core/qttps.js` (client) and `gateway/gateway.js`.

In plain words: the session key is not just the standard exchange. It is `HKDF( X25519 ‖ ML-KEM(primary) ‖ S-Corner-token )`, so an attacker must break **every** component. The S-Corner token is a second, independent ML-KEM-768 exchange (his "ML-KEM encapsulated session token"). The client sends a fresh challenge that the gateway must sign with ML-DSA-65 inside the hello (his "authenticated challenge-response"; a replayed hello is refused). A BB84 round (basis choice, sifting, QBER test; intercept-resend gives ≈25 % QBER) is simulated and its digest plus the QSAM angle tag go into the HKDF `info`. Keys rotate (Q-SINK's "dynamic key rotation") by a fresh handshake every 16 requests or 5 minutes.

Honest assessment — strengths: independent second KEM and signed challenge are real defense-in-depth and add replay protection; every parameter is covered by the signed transcript, Finished MACs and tests. Gaps: (1) BB84, QEL and the CHSH fingerprint need a photon channel / quantum hardware, which an internet connection does not provide, so they are classical simulations with **no secrecy value**; (2) the Kyoto document itself says the 96 %/93 %/99.7 % figures lack job IDs and raw counts, so they are not treated as evidence; (3) "99.97 % absorption" and "100 % security enhancement vs TLS 1.3" are not verifiable and not claimed; (4) the ML-KEM token gives the same assumption (MLWE) as the primary KEM, so it hedges implementation bugs, not a break of lattices; (5) no formal proof or third-party audit.

## 7. Threat model (Joseph's requirements)
Adversaries: (a) runs quantum cloud services / IBM-class hardware with Shor and Grover, at any time, including **harvest-now-decrypt-later**; (b) advanced AI-driven attackers (traffic analysis, phishing, protocol fuzzing).

| Requirement | Design | Test |
|---|---|---|
| Shor-resistant key exchange, HNDL | hybrid X25519 + ML-KEM-768 (`high`: ML-KEM-1024) + S-Corner ML-KEM token | `security.test.js` high mode |
| Shor-resistant identity | ML-DSA-65 gateway identity and name records; optional SLH-DSA-SHAKE-128f second registry signature (`requireSlh`) | SLH test |
| Grover margin | 256-bit keys: AES-256-GCM or ChaCha20-Poly1305 | aead test |
| Forward secrecy, frequent rekeying | fresh ephemeral keys per session; rekey after 16 requests / 5 min; gateway session tokens expire in 5 min | rekey test |
| AI traffic analysis | responses padded to 16 KiB, requests to 1 KiB buckets; client timing jitter | padding + jitter tests |
| Anti-phishing | `.q` name validation, homoglyph/punycode block, confusable-skeleton and edit-distance ≤2 lookalike warning | phishing test |
| Downgrade refusal | client accepts only the exact suite it requested; gateway offers nothing weaker; hello is signed so a MITM cannot rewrite it; **no fallback to classical for `qttps://`** (a user can still type `https://` deliberately, shown as non-PQC) | 4 downgrade tests |
| Tamper detection | AEAD tags, Finished MACs, signed hello/records | tamper test |

**Nothing here is provably unbreakable.** The security rests on unproven hardness assumptions (MLWE, hash functions, AES), on correct implementations of unaudited-for-this-use JavaScript libraries (`@noble/*` are independently audited, this protocol is not), and on endpoint security. First-use key pinning (TOFU) can be defeated by an attacker present at the first connection. The demo gateway identity is public unless `QTTPS_MASTER` is set. Simulated pieces are labelled as such everywhere in the UI.
