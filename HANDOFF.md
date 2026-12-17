# Handoff: domain-explorer (state as of 2026-12-16)

Read this first in a new context. It contains no passwords and must never contain any.
Only one session should write to this project at a time.

## Goal: met

> The web app is stood up, with the Windows domain sign-in steps and now a DC-to-DC replication lesson, all backed by the real lab.

- The app (Vite 8 + Svelte 5 + TypeScript 6) builds and runs: `npm run dev` on http://localhost:5173.
- It has six lessons:
  - **Kerberos AS:** 4 steps, 4 packets.
  - **Kerberos TGS:** 2 steps, 2 packets.
  - **Kerberos AP in SMB:** 4 steps, 8 packets.
  - **AD Replication:** 4 steps, 8 packets (new 2026-12-16). How DC02 pulls changes from DC01: machine TGT, endpoint-mapper port lookup, DCERPC bind to DRSUAPI (packet privacy), DsBind, DsGetNCChanges. The DsGetNCChanges payload is genuinely sealed on the wire (RPC packet privacy), so it is masked as `··`, like a Kerberos enc-part.
  - **AS-REP Roasting:** 3 steps, 4 packets (new 2026-12-17, red-team). From the WS01 foothold, a bare AS-REQ (no pre-auth) for `svc-asrep` returns an AS-REP whose enc-part is the account's own key — an `$krb5asrep$23$` hash cracked offline. Shows the normal pre-auth rejection first for contrast. DC log: 4768 with pre-auth type 0.
  - **Kerberoasting:** 3 steps, 3 packets (new 2026-12-17, red-team). An ordinary user (alice) asks the KDC for the `MSSQLSvc/svc-sql.corp.lab:1433` ticket; its enc-part is the service account's key — an `$krb5tgs$23$` hash cracked offline. The attacker never touches the service. DC log: 4769 for the SPN.
- **Red-team lessons** carry `flavor: 'red-team'` in the schema; the UI shows a red RED TEAM badge (drawer + overview) and an "ATTACKER FOOTHOLD" / "OFFENSIVE CAPTURE" marker on the stage. The roastable enc-part is masked `··` in the JSON (same as every ciphertext); the real crack runs against the raw (gitignored) pcap and its non-secret result (format, guesses, ms, key usage) is quoted via `{{crack:...}}` from `captures/<name>/crack.json`.
- Each lesson draws from its own real capture (a lesson may declare `source` in `lessons.config.mjs`; default is the sign-in capture):
  - The Kerberos lessons: alice opening `\\fs01.corp.lab\share` from WS01 (`captures/signin/ws01.pcapng`).
  - AD Replication: DC02 cold-rebinding to DC01 after a new user was created (`captures/replication/dc02.pcapng`).
  - Each packet records its provenance in `source: { pcap, frame, frames? }`.
- **Tests:** `npm test` runs 126 golden tests, all passing.
- **Build:** `npm run build` passes svelte-check with 0 errors.

## Resuming in a new context (checklist)

1. **Read** this file, then `CLAUDE.md`. The rules are there: no secrets in files, ask before committing, the lab is hands-off.
2. **PATH:** a new shell may not see Node or git yet:
   `$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')`
3. **Check the lab** (no elevation needed):
   ```powershell
   Get-VM | Select-Object Name, State          # if any are Off after a host restart: Start-VM DC01; then DC02, FS01, WS01
   $g = Import-Clixml "$HOME\lab-guest.cred"; $da = New-Object pscredential ('CORP\Administrator', $g.Password)
   'DC01','DC02','FS01','WS01' | ForEach-Object { Invoke-Command -VMName $_ -Credential $da { "$env:COMPUTERNAME $((Get-CimInstance Win32_ComputerSystem).Domain)" } }
   ```
   Each should answer `corp.lab`.
   - If the lab is broken, revert to the checkpoint: `Get-VM | ForEach-Object { Restore-VMSnapshot -VMName $_.Name -Name domain-ready -Confirm:$false }`.
   - Or re-run `lab\Build-Lab.ps1 -Phase Domain`. It is idempotent.
4. **Check the app:** `npm test` (expect 126 passed) and `npm run build` (expect 0 errors).
5. **Preview the app:** start it with the Claude browser pane, `preview_start` name `domain-explorer`.
   - That config is in `C:\Users\user\Desktop\.claude\launch.json`, because the preview tool reads it from the session's original folder.
   - It runs `npm --prefix ...\domain-explorer run dev` on port 5173.
   - The dev server from the previous session stops with that session.
6. **Ask the user what's next.** The open choices are under "Known issues and follow-ups" below. The most natural next steps:
   - the admin steps: remove NAT, install Wireshark
   - lesson 1 (DC locator), or lesson 5 (PAC with keytab)

**Last verified** 2026-12-17 22:06:
- all four VMs running; red-team target accounts `svc-asrep` and `svc-sql` present on DC01 (RC4-enabled, lab-only)
- four captures present (`captures/signin`, `captures/replication`, `captures/asrep-roast`, `captures/kerberoast`)
- both red-team captures cracked from their raw pcaps (AS-REP roast 105/1000 guesses; Kerberoast 561/1000), `crack.json` written in each
- 126/126 tests and the build passing; both red-team lessons render (RED TEAM theme, offline-crack evidence)

## Key documents

| File | What it is |
| --- | --- |
| `C:\Users\user\Desktop\domain-explorer-plan.md` | Build brief: architecture, lessons, lab, pipeline and tests |
| `C:\Users\user\Desktop\hyperv-lab-context.md` | How the lab runs on this host, and the security rules |
| `CLAUDE.md` | Short rules and commands, loaded automatically |

## Lab (all VMs running, with checkpoint `domain-ready`)

| VM | OS | IP | Role |
| --- | --- | --- | --- |
| DC01 | Server 2025 Std eval 26100.32230 | 192.168.50.10 | DC, DNS, KDC for forest **corp.lab** (NetBIOS CORP). DNS forwarders 192.168.10.98 and 8.8.8.8 |
| DC02 | Server 2025 Std eval 26100.32230 | 192.168.50.11 | Replica DC (added 2026-12-16), DNS. Checkpoint `replica-ready`. Replicates with DC01, 0 failures both ways. User `rowan` exists from the replication capture trigger |
| FS01 | Server 2025 Std eval | 192.168.50.20 | Member. Share `\\fs01.corp.lab\share` (`C:\Share`, Domain Users read) containing `readme.txt` |
| WS01 | Windows 11 Pro 26300.9457, vTPM | 192.168.50.50 | Member, where lessons are triggered |

- **Switch and NAT:** `DomainExplorer` is Internal, Id `ddbb56bf-…`; the host is 192.168.50.1 and is the mirroring Destination.
  - NAT `DomainExplorerNAT` is **still on**. The plan wants it removed before captures, but that needs an admin: `Remove-NetNat DomainExplorerNAT`.
  - The current capture is fine because its frames are selected by the map; the NAT only adds background traffic.
- **Credentials:** DPAPI files in `$HOME`; never print them.
  - `lab-guest.cred`: guest Administrator, which is also `CORP\Administrator`. Its password is weak, but the domain only enforces complexity on password changes.
  - `lab-dsrm.cred`: DSRM password (generated).
  - `lab-alice.cred`: `CORP\alice` (generated, never expires).
  - `lab-svcasrep.cred` / `lab-svcsql.cred`: the two red-team target accounts (deliberately weak, classic passwords present in the crack wordlist). Lab-only throwaways; `Setup-RedTeamTargets.ps1` reads them so no password sits in any committed file.
  - `hvsandbox.cred`: unused.
- **Access:** Claude's non-elevated process runs Hyper-V and PowerShell Direct directly; the user account is in Hyper-V Administrators. `hvsandbox` doesn't work (WinRM host fails to start) and isn't needed.
- **Checkpoints:** `domain-ready` on DC01/FS01/WS01; `replica-ready` on DC02 (taken right after promotion, before any capture). There is no `baseline` yet; the plan takes that after patching.

### Lab scripts (`lab\`)

- **`Lab.psm1`:** answer-disc builder, VM creation, boot keypresses, `Wait-VMDirect` and `Save-VMScreen` (console PNG over WMI).
- **`Build-Lab.ps1 -Phase All|Install|Domain`:** idempotent, fully unattended. Lessons learned are built in:
  - A generated DSRM password, because the guest password failed complexity.
  - Retries when PowerShell Direct fails to open.
  - Waits for the DC locator SRV record before joining.
  - **Restarts from the host after promotion or a join**: before that restart, the guest refuses the local Administrator.
- **`Capture-Signin.ps1 [-Name signin]`:**
  - Ensures the FS01 share exists, clears WS01's tickets and DNS cache, and runs pktmon on WS01 and DC01.
  - Trigger: `New-PSDrive` as alice.
  - Copies `ws01.pcapng`, `dc01.pcapng`, `dc01-events.xml` (4768/4769/4771 for alice) and `capture.json` to `captures\<name>\` (gitignored).
- **`Add-ReplicaDC.ps1 -Phase All|Install|Promote`:** idempotent, fully unattended. Creates DC02, installs Windows, then `Install-ADDSDomainController` to promote it as a replica in corp.lab, restarts from the host, verifies `repadmin /showrepl`, and takes the `replica-ready` checkpoint. Reuses `Lab.psm1` and the same creds as Build-Lab.
- **`Capture-Replication.ps1 [-Name replication]`:** captures DC01↔DC02 replication, hands-off.
  - Starts pktmon on DC01 and DC02, creates/updates user `rowan` on DC01, then **cold-starts** DC02's replication: `klist -li 0x3e7 purge` + stop/start NTDS (in one scriptblock, error-tolerant, waits for Netlogon), then `repadmin /replicate DC02 DC01 ... /force`. The cold start is needed because DCs hold a persistent replication connection with a cached RPC binding — a warm re-sync skips the handshake (bind/EPM/Kerberos).
  - Copies `dc02.pcapng` (primary), `dc01.pcapng`, `dc02-events.xml` (4932/4933), `showrepl.txt`, `capture.json` to `captures\replication\`.
  - **Caution:** the NTDS stop/start briefly takes DNS/Netlogon down on DC02; the script tolerates it, but if a run aborts mid-way, reboot DC02 to recover (a plain reboot brings services up in the right order). `replica-ready` predates the capture, so reverting to it is clean.
- **`Setup-RedTeamTargets.ps1`:** idempotent, hands-off. Creates `svc-asrep` (pre-auth disabled) and `svc-sql` (SPN `MSSQLSvc/svc-sql.corp.lab:1433`), both RC4-only (`msDS-SupportedEncryptionTypes = 4`), with passwords from the two `.cred` files. Run once before the red-team captures.
- **`Invoke-AsRepRoast.ps1`:** a self-contained AS-REP roaster (hand-built DER AS-REQ, no pre-auth, RC4 requested, over TCP 88 with .NET sockets). Pure PowerShell, runs on a plain workstation; sends no credential. Used by the capture script and runnable standalone.
- **`Capture-AsrepRoast.ps1 [-Name asrep-roast]`:** pktmon on WS01 + DC01; runs the roaster on WS01 against `svc-asrep`; exports 4768 (pre-auth type 0). Output `ws01.pcapng`, `dc01.pcapng`, `dc01-events.xml`, `capture.json`.
- **`Capture-Kerberoast.ps1 [-Name kerberoast]`:** pktmon on WS01 + DC01; as **alice** (PowerShell Direct accepts the domain user), requests the SPN ticket via .NET `KerberosRequestorSecurityToken`; exports 4769 for the SPN. Same output set.

## Pipeline (`tools/pcap2lesson/`, plain Node, no tshark)

- **Reading and transport:**
  - `capture.mjs` reads pcapng and pcap.
  - `net.mjs` decodes Ethernet, IPv4, TCP and UDP and does TCP reassembly.
  - It handles **large send offload**: outbound pktmon frames carry IPv4 total length 0, so it uses the captured length instead.
- **Protocols:**
  - `der.mjs`: DER reader.
  - `kerberos.mjs`: AS, TGS, AP and KRB-ERROR; padata, ETYPE-INFO2 and `lockedWith` per encrypted part.
  - `smb2.mjs`: SMB1 hello, SMB2 header, NEGOTIATE, SESSION_SETUP, then SPNEGO and the GSS Kerberos AP-REQ/AP-REP, plus TREE_CONNECT. `spnego` is exported and reused by `dcerpc.mjs`.
  - `dcerpc.mjs` (new 2026-12-16): DCE/RPC connection-oriented PDUs (bind/alter-context/request/response), recognises the DRSUAPI and endpoint-mapper (ept) interface UUIDs and DRS/ept opnums, reads the auth trailer (type + level) and the ept_map tower's dynamic port, and masks the sealed stub under packet privacy. `analyze.mjs` reassembles any non-88/445 TCP stream that sniffs as DCERPC and decodes it in frame order, carrying each connection's bound interface as a hint (so a Request PDU's opnum resolves). proto is `DRSUAPI`, `EPM` or `DCERPC`.
- **Analysis:** `analyze.mjs` turns a capture into messages with field maps. `dump.mjs <pcap> [--fields <frame>]` lists them.
- **Lessons:**
  - `lessons.config.mjs` holds the step selectors and hand-written text.
  - Quoted values are written as `{{eN:path}}` (decoded fields), `{{event:4768}}` (DC log), or `{{crack:key}}` (offline-crack result from `captures/<name>/crack.json`). The build fails if a quote doesn't resolve.
  - `build-lessons.mjs` writes `src/lessons/windows-domain/*.json` plus `frames.map.txt`, the frames used by each step.
- **Offline crack (red-team lessons):** `crack.mjs` lifts the roastable enc-part straight from the raw pcap, prints the `$krb5asrep$`/`$krb5tgs$` hash, and dictionary-cracks it with the pure-JS RC4-HMAC verifier in `kcrypt.mjs` (MD4 + RC4 by hand, since OpenSSL 3 disables both). It writes non-secret facts to `crack.json` and prints the recovered password to the console only — never to a file.
    - `node tools/pcap2lesson/crack.mjs asrep-roast asrep svc-asrep captures/redteam-wordlist.txt`
    - `node tools/pcap2lesson/crack.mjs kerberoast kerberoast svc-sql captures/redteam-wordlist.txt`
    - Wordlist `captures/redteam-wordlist.txt` (gitignored) contains the two lab passwords amid 1000 common ones.
- **Sanitising:** every opaque field is zeroed and shown as `··`: EncryptedData ciphertext, SMB2 signatures and the SPNEGO mechListMIC. Lab IPs are kept; they are private and lab-only.
- **Bug found and fixed by the golden tests:** Kerberos-over-TCP field offsets were 4 bytes early (the record mark), so masks were off by 4. Fixed in `analyze.mjs` and covered by the re-decode test.

### Capture facts worth knowing (from the real frames)

- **Kerberos uses TCP 88 from the first message** on this Windows build; there is no UDP and no RESPONSE_TOO_BIG.
- **Realm canonicalisation:** WS01 asks for `krbtgt/CORP` (the short realm) with `canonicalize`, and the KDC answers `CORP.LAB`.
- **Encryption types:** the client offers etypes 18, 17, 23 and 3, and every ticket is AES-256 (18). DC01's 4768 and 4769 events agree (`0x12`).
- **SMB:**
  - A new connection opens with an SMB1 multi-protocol NEGOTIATE.
  - The SMB2 NEGOTIATE then offers 2.0.2–3.1.1, and 3.1.1 is chosen.
  - TREE_CONNECT after the session is signed.
- **The test harness adds traffic:** `New-PSDrive` first used the connection for the running `CORP\Administrator` session (frames 69–146), then alice's sign-in ran on the same connection.
  - Lesson selectors anchor on alice's AS-REP and TGS-REP, because a TGS-REQ or AP-REQ doesn't show the client name.

## App (`src/`)

- **`schema/lesson.ts`:** Zod schema. Lessons are validated at load time, and invalid ones are reported in the UI.
- **Visual style (restyled 2026-12-14 to match the live Protocol Explorer look, in original code and art):**
  - Noto Sans Mono (OFL, `@fontsource/noto-sans-mono`, bundled locally for the CSP).
  - Blue ink on near-white, or a navy dark theme. Square panels with 0.8px rules and uppercase titles. Tokens are in `app.css`.
  - Layout: a header (brand mark, OSI layer 1–7 boxes, search with Ctrl K, shortcuts popover, theme toggle), the lessons sidebar on the left, the stage in the centre, PROTOCOL OVERVIEW on the right, and PACKET FLOW at the bottom.
  - `thedatafoundation/protocol-explorer-app` on GitHub is **not** the source of that site. It is a Story Protocol IP-asset explorer (Next.js) with no LICENSE, so it gives no reuse rights either.
- **Components:**
  - `Drawer`: ALL/KERBEROS filter, search filtering, lessons with numbered steps.
  - `NetworkView` + `Device` + `lib/iso.ts`: an isometric line-art topology. WS01, DC01 (with a krbtgt vault) and FS01 all connect through the DomainExplorer switch, and packets travel host, switch, host with key padlocks. A callout shows `packet.lines`.
  - `SequenceView`: a ladder with diagonal arrows, step headings, times and real frame numbers.
  - `PacketTable`: numbered colour circles, plus a FRAME column. The controls (speed, back, PLAY, STEP, reset) are in the PACKET FLOW header in `App.svelte`. Keys: Space, ←/→, S, R, Esc, Ctrl K, ?.
  - `PacketDetail`: an overlay on the stage, opened by clicking a row or arrow, with prev/next/close. It has a layer bar, the field tree grouped by layer (with notes, E.G. and `··` badges, padlocks), and a hex/ASCII view with highlighting and click-a-byte.
  - `KeyLegend`, `BrandMark` (an isometric padlock in viewfinder corners).
- **Other:** light and dark theme in localStorage. The CSP in `index.html` (`default-src 'self'`) works.
  - The console note "script-src was not explicitly set" comes from the browser pane injecting an inline script, which the CSP correctly blocks. The app itself has no inline scripts.

## Known issues and follow-ups

1. **Commits and remote:** `origin` is `git@github.com:hocuspocuspizzaonyourfocus/domainexplorer.git`, with `main` tracking it. It was first pushed 2026-12-14 at `5f83cc4`, which merged GitHub's README and MIT LICENSE. Ask before committing or pushing, and use the Co-Authored-By trailer.
   - **SSH:** key `~/.ssh/id_ed25519_github` (no passphrase), mapped to github.com in `~/.ssh/config`.
   - **Author identity:** git has no saved one. Commit with `-c user.name=hocuspocuspizzaonyourfocus -c user.email=hocuspocuspizzaonyourfocus@users.noreply.github.com`. Never use the user's personal email: the local history was rewritten to the noreply address before the first push, so earlier commit IDs changed.
   - **Next:** deploy by importing the repo into Vercel (Vite preset: `npm run build`, output `dist`).
   - Edit text files with UTF-8-safe tools. Windows PowerShell 5.1's `Get-Content`/`Set-Content` garble non-ASCII characters such as `··` and `→`.
2. **NAT is still on:** removing it needs an admin. After patching, take the `baseline` checkpoint.
3. **Wireshark/tshark isn't installed**, so tshark can't yet referee the decoder; the installer is in `C:\HyperV\domain-explorer\ISOs`. Once it's installed, add a test that compares the field maps with `tshark -T json -x`.
4. **Not built yet:** the keytab "decrypt" toggle and lesson 5 (the PAC). Both need key extraction from the lab DC (DSInternals), restricted to the lab.
5. **The DC01 cross-check capture** (`dc01.pcapng`) is saved but not yet compared in tests.
6. **Plan lessons still to do:** 1 (DC locator), 6 (NTLM), 7 (LDAP), 8 (delegation), 9 (full sign-in).
7. **Dev server quirk:** after editing a component's `<style>`, the Vite/Svelte dev server sometimes keeps stale CSS. Restart `npm run dev` if a style change doesn't show.
