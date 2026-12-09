# X-QSO: Explainable Quantum Security Orchestrator

A working simulation that uses quantum key distribution (BB84) and post-quantum
cryptography (ML-KEM-768, ML-DSA-65) together. Every hybrid key keeps the complete
256-bit QKD secret and the complete 256-bit ML-KEM secret, and a model predictive
controller, planning on a conformal bound of an XGBoost key-yield forecast, decides which
sessions receive scarce QKD key, always serving sensitive sessions first.

## Documents (`docs/`)

| File | What it is |
|---|---|
| `X-QSO_Team_Guide.pdf` | **Start here.** The whole project explained: idea, architecture, algorithms, tech stack, how to run, results, viva questions |
| `X-QSO_IEEE_Paper.pdf` | The IEEE conference paper (final design and evaluation) |
| `X-QSO_Implementation.pptx` | Implementation slides |
| `X-QSO_PRD_v3.3.pdf`, `X-QSO_Implementation_Roadmap_v2.1.pdf` | Original requirements and plan. They describe the earlier byte-split key blending, which the final design replaced |
| `X-QSO_Difficulty_Rating.pdf` | Component difficulty assessment |

The hub keeps user keys isolated: Alice's phone, Bob's phone and Bob's vault run as separate
device-agent processes that generate and keep every user key. The hub holds public keys,
ciphertext and its own CA key, nothing that can decrypt a message or a file.

## Run it

```bash
# from Major-project/xqso-platform, once:
uv venv --python 3.13 .venv                       # Python 3.13 links OpenSSL 3.5 (needed for PQ TLS)
uv pip install --python .venv -r requirements.txt
# then:
.venv/Scripts/python.exe run.py
```

Older Pythons still run everything except post-quantum TLS: on OpenSSL below 3.5,
`--tls` / `--mtls` warn and fall back to classical key exchange.

Open http://127.0.0.1:8000. On the first run, `run.py` builds the dashboard
(needs Node 20+) and trains the advisor (about 10 s). The hub then starts the three
device agents (ports from 8101), and each generates its own ML-DSA-65, ML-KEM-768 (and,
for the vault, RSA-4096) keys. Agent logs are in `data/agents/`.

**First use of each device:** a new device writes a one-time setup code to
`data/agents/<device>/SETUP-CODE.txt` (the console lists them). In the dashboard, open
Secure messages or Encrypt files, enter that code and choose a passcode of at least 8
characters. After every restart each device is sealed until you unlock it once.

| Command | What it does |
|---|---|
| `python run.py` | API and dashboard on port 8000 |
| `python run.py --tls` | HTTPS only, TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768), on https://localhost:8443; devices serve TLS too (certificates from a local CA in `data/tls/`) |
| `python run.py --mtls` | As `--tls`, and every client must present `data/tls/client.crt` (for API and MCP clients) |
| `python run.py --retrain` | Retrain the XGBoost ensemble first |
| `python backend/tests/test_xqso.py` | 31 end-to-end checks (13 start a throwaway hub and agents, one of them under `--mtls`) |
| `cd frontend && npm run dev` | Dashboard with hot reload on :5173 (proxies to :8000) |
| `cd frontend && npm run build` | Lints React hook rules (a hook after an early return crashes the app), then builds |

## What is real, what is simulated

| Part | Status |
|---|---|
| BB84 | **Real** quantum circuits on Qiskit Aer (stabilizer method), 4,096 photons per round, intercept-resend Eve inside the circuit |
| CASCADE error correction | **Real** 4-pass Brassard–Salvail with the cascade effect; leaked bits are counted |
| Privacy amplification | **Real** Toeplitz universal hashing; final length from the finite-key bound |
| ML-KEM-768/1024, ML-DSA-44/65/87 | **Real** FIPS 203 / 204, constant-time OpenSSL 4.0 via `cryptography` (ML-KEM-512 falls back to kyber-py) |
| Device telemetry | **Signed** with ML-DSA-65, counter and timestamp; forged, replayed and stale reports are rejected |
| AES-256-GCM, HKDF-SHA3-256, RSA-4096 OAEP | **Real** (`cryptography`) |
| XGBoost and TreeSHAP | **Real** trained ensemble; exact SHAP via `pred_contribs` |
| Fibre channel | Simulated: 0.2 dB/km loss, detector efficiency, dark counts, depolarising noise |
| Training data | Synthetic, labelled by a documented expert policy (`xaisa.policy`) |
| Device telemetry, traffic for MAC | Simulated |

## Zero-knowledge split

| | Hub (`zk.py`, `api.py`) | Device agents (`agent.py`) |
|---|---|---|
| Keys | CA / audit key, edge-node telemetry key | Every user ML-DSA, ML-KEM and RSA private key, sessions, ratchets, QKD key copies |
| Data | Signed directory of public keys, revocations, ciphertext relay, encrypted file store, audit log | Plaintext messages and files |
| Talks to | Agents over HTTP, or mutual TLS with `--mtls` | The hub, and each other directly for QKD keys |

- Message delivery is a long poll: the hub answers an agent as soon as a wire arrives
  (17 ms median from send to verified on the other device).
- Files encrypted before the split are moved on first start: the hub decrypts them once,
  Alice's device re-encrypts them for Bob's vault, and the hub deletes its old keys.
- `GET /api/zk/proof` (and the "What the hub holds" panel on Encrypt files) reports what
  the hub holds, computed from its own state.
- **Each device opens only for its owner.** Reading or sending messages, rotating keys,
  encrypting and decrypting need a sign-in with the device's passcode (dashboard, or the
  MCP `sign_in_device` tool). Five wrong attempts lock it for 30 s, doubling each time.
  - *Claiming a device* needs its one-time setup code, so reaching it first is not enough.
  - *Keys at rest* are sealed: the state is encrypted under a storage key wrapped only by
    scrypt(passcode). After a restart the device enrols its public keys but stays sealed,
    with its messages waiting at the hub, until the owner signs in.
  - *Drills* act on a device only while its owner allows them ("Allow drills", one hour;
    MCP `allow_drills`). Even then the hub can never read an inbox or decrypt a file.
  - QKD keys on the direct link must be signed by an enrolled device, and browsers can
    reach a device only from the dashboard's origin.
- The hub restarts an agent that crashes on start-up. On this Windows setup
  `qiskit_aer`'s native extension dies during import in about 1 start in 3.

## The eight screens

1. **Overview**: a plain-language status line, the 32 bytes of the live key coloured by source (blue = quantum, graphite = post-quantum), the security score and quantum share over time, the error rate against the 11% limit, the blend rules, the advisor's reasons and an activity feed. Seven scenarios are one click each: clean link, long-haul fibre, partial tap, full intercept, device under load, threat elevated, spoofed telemetry. An "Adjust manually" button opens all the sliders.
2. **Quantum channel**: a photon-by-photon BB84 trace and the bit funnel (sent → sifted → sampled → secret), plus a sweep of key rate against distance.
3. **Encrypt files**: the PRD pipeline (7.5) running on Alice's device, with per-step timings, advisor override, decryption on Bob's vault with verification, the stored envelope, and what the hub holds.
4. **Secure messages**: each pane is that person's own device, talking to its agent directly; the hub only relays ciphertext. Per-message ratchet, and a "flip one bit" switch shows ML-DSA catching tampering.
5. **Advisor and audit**: a what-if tool over all 12 features with a SHAP waterfall (base value, each input's exact Shapley value, final score); advisor operations (simulate an outage, during which the written policy decides; retrain and verify, which promotes a new model only if it passes five checks); backups; and the hash-chained, signed audit ledger with lookup by hash. "Simulate an insider edit" breaks the chain on purpose.
6. **Attack lab**: spoofed QBER sensor, evasion attack, training-data poisoning and an empirical robustness curve.
7. **PQC migration**: 30 months of simulated traffic comparing a naive detector with MAC, plus a month-by-month calibration table.
8. **Incident drills**: see below.

## Incident drills

Thirteen drills, in four areas, inject a real fault into the running system:

| Area | Drills |
|---|---|
| Quantum channel | fibre tap, tap hidden by a faked sensor, polarisation drift, detector blinding |
| Endpoints and keys | device overload, stolen device, failed key rotation, message replay, forged telemetry |
| AI and data | poisoned retraining batch, advisor input drift |
| Integrity and compliance | insider edit of the audit log, RSA-4096 broken by a quantum computer |

After injection nothing is scripted:

- **Detection** runs every cycle on the system's own measurements: BB84 aborts, the
  physics check, blend state, impossible travel between device check-ins, key
  confirmation, the receiver's replay check, input-drift statistics, the hash chain,
  label screening and a crypto inventory scan. Time to detect is measured.
- **Responses** change the simulated world, and some take several cycles:
  - reroute the fibre or send a crew
  - revoke a device or rotate keys
  - re-publish a key or install a detector watchdog
  - roll back a telemetry agent or quarantine labels and retrain
  - block a source, re-encrypt files, or restore a signed record
- **Verification**: a drill resolves only after a fix *and* every live check passing
  for 3 cycles in a row. A wrong or partial fix leaves it open, and the failing check
  says why.

Some drills are designed so the obvious response is wrong:

- **Stolen device:** rekeying before revoking hands the thief the new keys.
- **Detector blinding:** rerouting doesn't help, because the attack is on the receiver.
- **Remote wipe:** it doesn't stop a thief who already copied the keys.

Each finished drill writes a signed summary to the audit log.

Messaging was hardened to support these drills:

- device agents with their own keys and a CA-signed key directory
- key confirmation on every rotation
- per-party ratchets that delete used keys
- a revocation list
- replay rejection by sequence number

## Let an LLM operate it (MCP)

`mcp_server/server.py` is an MCP server that exposes the live platform to an LLM.
It calls the running X-QSO API, and the device agents for files and messages, so
anything the LLM does appears on the dashboard, and the other way round.

- **Claude Code:** the project root `.mcp.json` registers it as `xqso-mcp`. Open the
  `Major-project` folder in Claude Code and approve the server when asked.
- **Claude Desktop or any other MCP client:** run
  `xqso-platform/.venv/Scripts/python.exe xqso-platform/mcp_server/server.py` over stdio.
  Set `XQSO_URL` if the platform is not on `http://127.0.0.1:8000`.

**37 tools:**

| Group | Tools |
|---|---|
| Platform | `start_platform` (launches X-QSO if it is down), `get_status`, `get_events` |
| Conditions | `set_scenario`, `set_conditions`, `set_blend_override`, `set_migration_month` |
| Quantum | `run_bb84`, `sweep_key_rate` |
| Drills | `list_drills`, `start_drill`, `get_drill`, `run_drill_action`, `wait_for_drill`, `end_drill` |
| Files | `encrypt_file` (on Alice's device; local path or text), `list_files`, `decrypt_file` (on Bob's vault), `get_envelope` |
| Messages | `send_message`, `get_messages` (per device), `rotate_session_keys` |
| Devices | `sign_in_device` (passcode, plus setup code for a new device, from the user), `allow_drills`, `verify_zero_knowledge` |
| Advisor and audit | `explain_decision`, `retrain_advisor`, `set_advisor_offline`, `verify_audit_log`, `list_audit`, `get_audit_record` |
| Operations | `set_score_weights`, `rollback_migration_phase`, `backup_now`, `list_backups` |
| Research | `run_attack`, `simulate_migration` |

**3 prompts:**

- `incident_response`: run one drill end to end and write a report.
- `security_review`: review the live system.
- `drill_campaign`: run every drill and compare the results.

File and message tools need `sign_in_device` first, and device drills need `allow_drills`; the LLM has to ask you for codes and passcodes.
Tools carry read-only and destructive hints, so a client can auto-approve the safe ones.
`python mcp_server/smoke_test.py` drives a full drill through a real MCP client (set
`XQSO_PASSCODE_ALICE` and `XQSO_PASSCODE_VAULT` to include the file round trip).

## Measured results

| PRD target | Result |
|---|---|
| OQSI < 100 ms (NFR-OQSI-01) | < 1 ms to compute; a full cycle including BB84 takes about 0.4–0.8 s |
| XAI explanation < 200 ms (FR-XAI-02) | 7 ms standalone, 16–20 ms under live load |
| File encryption, 1 MB | 470–790 ms on Alice's device (decryption on the vault 50–70 ms) |
| File encryption, 100 MB (< 30 s) | 1.7–2.1 s encrypt, 1.6–1.9 s decrypt; streamed in 4 MB chunks, memory bounded (limit 256 MB) |
| KBR adaptation < 500 ms (SC-02) | about 0.05 ms to re-blend on any change; a fresh BB84 round starts at once |
| Malware scan (SEC-07) | In memory through Windows AMSI (Microsoft Defender) plus the EICAR signature; AMSI and EICAR test samples blocked |
| Backups (REL-03) | Every 6 h, last 8 kept, each copy's audit chain re-verified (0.3 s); devices back up their own sealed keys |
| Message delivery < 300 ms | 17 ms median, 21 ms p90, send to verified on the other device |
| Zero-knowledge server (SEC-03) | Hub holds 0 user private keys, 0 file keys, 0 QKD keys (checked live and in tests) |
| Abort at QBER > 11% (FR-QKD-06) | Intercept-resend measures 25–28% and aborts |
| Sifting efficiency > 50% (FR-QKD-03) | about 51% |
| ML-KEM-768 keygen < 100 ms, encaps < 50 ms | under 1 ms and 0.05 ms (OpenSSL) |
| ML-DSA-65 signature < 100 ms | 0.7–0.8 ms (OpenSSL) |
| Detector blinding, 1–150 km | 140 of 140 caught by test slots, no false alarms |
| TLS (SEC-02) | `--mtls`: TLS 1.3 only; TLS 1.2 and certificate-less clients refused |
| MAC false positives < 10% during transition (FR-MAC-02) | 3.6% (peak 7%); naive detector peaks at 35% and is switched off for 20 months |
| Phase detection > 95% (FR-MAC-01) | 100% at normal speed, 97% at 1.5× |
| Telemetry injection | Caught at about 13 sigma; 0 Eve-known bytes reach the key, compared with 24 B without QPCV |
| Poisoning, 15% of sensitive labels | Critical files sent to classical crypto: 0.9% with clean data, 20.6% when poisoned, 2.8% after label screening |
| Evasion, ε = 10%, 1,000 targets | 3.2% against one unchecked model, 1.3% with vote and physics checks, **0% caused by the attack** with signed telemetry and downgrade protection |

With signed telemetry the attacker can only degrade the real channel (raise QBER, lower
the key rate). Downgrade protection refuses classical when that is the only reason for
it. Across 15,000 targets at 10–30% budgets, no success was caused by the attack. The
model still misjudges 0.1–0.4% of targets with no attack at all, which is an accuracy
limit, not an attack.

**Simulation limits:** the devices are processes on the same machine as the hub, so
while one is unlocked its keys sit in process memory that a debugger running as you
could read; sealed key files resist everything but offline guessing of a weak passcode;
and the setup code is a file standing in for the code in the box.

## Where this departs from the PRD, and why

- **Storage.** The PRD names Redis, InfluxDB, MongoDB, PostgreSQL and MinIO. Here, one SQLite file plus an `objects/` folder fills all five roles for a single-node simulation. Each table in `store.py` notes which store it stands in for.
- **PQC library.** The PRD names liboqs, which needs a C toolchain on Windows (risk R02). The `cryptography` library's OpenSSL 4.0 ML-KEM and ML-DSA are used instead: also constant-time C, no build step. Keys from the earlier pure-Python build are kept as legacy keys, so old signatures and files still verify and decrypt.
- **KBR = 0 on abort.** SAF-KBR-01 says KBR is never 0, but FR-QKD-06 aborts the QKD key. When there is no QKD key there is nothing to blend, so KBR is 0. This is the only exception; everything else stays within 5–95%.
- **KBR formula.** The 4.3 state machine selects the band, and the 4.2 sigmoid positions KBR inside it. Using the sigmoid alone could not satisfy the state ranges in the table.
- **"Blockchain-anchored" audit.** This is implemented as a SHA3-256 hash chain with ML-DSA signatures. That gives the same tamper evidence without a chain to run.
- **Adversarial training.** PGD needs gradients, and tree models have none. Random-search attacks generate the adversarial examples instead, and the policy oracle labels them.
- **Zeroization** is best effort in Python (see the `ponytail:` note in `mixer.py`).

## Layout

```
xqso-platform/
├── run.py                  start everything
├── backend/xqso/
│   ├── qkd.py              BB84 + CASCADE + Toeplitz (PRD 7.1)
│   ├── pqc.py              ML-KEM / ML-DSA (7.2)
│   ├── kbr.py              blend ratio and state machine (4)
│   ├── mixer.py            full-secret HKDF-SHA3-256 hybrid combiner
│   ├── orchestrator.py     QKD key inventory, allocation rules, MPC
│   ├── yieldcast.py        XGBoost key-yield forecaster + conformal bound
│   ├── oqsi.py             security index (3)
│   ├── xaisa.py            XGBoost ensemble + TreeSHAP (5)
│   ├── defense.py          QPCV and the attack experiments (6.1)
│   ├── incidents.py        incident drills: faults, detection, responses (7.8)
│   ├── mac.py              migration-aware calibration (6.2)
│   ├── store.py            SQLite, audit chain, file store
│   ├── engine.py           live loop, advisor decisions, telemetry
│   ├── zk.py               zero-knowledge hub: directory, relay, agent supervision
│   ├── agent.py            device agent: keys, sessions, messages, file pipeline
│   └── api.py              FastAPI + WebSocket
├── backend/tests/test_xqso.py
├── mcp_server/             MCP server for LLM operation + smoke test
└── frontend/src/           React dashboard (views/, charts.jsx, ui.jsx)
```

Runtime data (database, hub identity, encrypted files, and each agent's keys under
`data/agents/`) lives in `data/` and is safe to delete; it is recreated on the next
start. Deleting `data/agents/` loses the keys, and with them every stored file.
