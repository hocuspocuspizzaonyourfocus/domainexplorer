# domain-explorer

An original protocol-teaching web app with a **Windows Domain** category (Kerberos, NTLM, LDAP and more). Every Windows Domain packet comes from real captures in a local Hyper-V lab.

**Start here:** [HANDOFF.md](HANDOFF.md) has the live status, known issues and ordered next steps.
- Build brief: `C:\Users\user\Desktop\domain-explorer-plan.md`
- Lab operations and security rules: `C:\Users\user\Desktop\hyperv-lab-context.md`

## Rules

- Never print, log or write passwords or credential contents. That includes `CLAUDE.md`, `HANDOFF.md`, scripts and lesson JSON. Credentials live only as DPAPI `*.cred` files in `$HOME`, loaded with `Import-Clixml` and passed as `PSCredential` objects.
- Never commit raw captures, keytabs, `.etl`/`.pcapng` files or `.cred` files. They live in `captures/`, which is gitignored.
- Lab work is hands-off: drive the VMs with PowerShell Direct (`Invoke-Command -VMName`) from the user's own non-elevated process, which is in Hyper-V Administrators. Don't ask the user to sign in to VMs. Only admin (UAC) installs and policy choices go to them.
- Only touch disks and VHDs under `C:\HyperV\domain-explorer`. Never attach host disks.
- Original code and art only: don't copy from Protocol Explorer, which has no license.
- Placeholder lesson values must carry `example: true`. Encrypted bytes are masked and shown as `··` (`opaque: true`).
- Lesson text in `tools/pcap2lesson/lessons.config.mjs` quotes values as `{{eN:path}}` (a decoded field) or `{{event:4768}}` (DC01 log). Never type a value by hand. `src/lessons/windows-domain/*.json` is generated: edit the config, then run `npm run lessons`.
- A re-capture changes the frame numbers and the example values. Afterwards run `npm run lessons` and then `npm test`, and check `frames.map.txt`.
- Ask before committing. Commits end with the Co-Authored-By trailer from the session's attribution reminder.

## Commands

```powershell
& .\lab\Build-Lab.ps1 -Phase Domain   # finish or repair the lab (idempotent; ~15–25 min, run in background)
npm run dev                           # app dev server
npm run build                         # svelte-check + vite build
npm test                              # vitest golden tests
npm run lessons                       # pcap2lesson: each lesson built from its own capture (default captures/signin) -> src/lessons/windows-domain/*.json
& .\lab\Capture-Signin.ps1 -Name signin   # re-capture alice's sign-in (pktmon on WS01 + DC01)
& .\lab\Add-ReplicaDC.ps1             # add/repair DC02 as a replica DC (idempotent; run in background)
& .\lab\Capture-Replication.ps1       # re-capture DC01<->DC02 replication (cold-rebinds DC02; pktmon on both)
node tools/pcap2lesson/dump.mjs captures/replication/dc02.pcapng [--fields <frame>]   # inspect a capture
```

PATH in a fresh shell: `$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')`
