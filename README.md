# Hisn hash list

A small list of SHA256 hashes of recently seen malware, rebuilt once a day and used by the free **Hisn** security tool for Windows.

- **Data sources:** [MalwareBazaar](https://bazaar.abuse.ch) and [ThreatFox](https://threatfox.abuse.ch) by abuse.ch, published here with their permission.
- **What is published:** only SHA256 hashes, malware family names and the day each hash was added. No samples.
- **Files** (under the `list` release): `full.txt.gz` (last 12 months), `recent.txt.gz` (last 14 days), `info.json`.
- **Weekly base:** `base.db.gz` (the whole MalwareBazaar archive of Windows-relevant files plus ThreatFox file hashes, rebuilt once a week), with `base-families.txt` and `base-info.json` (version, counts, SHA256 of the file).
  Fixed-width lines `sha256|FFFF|DDDDD` sorted by hash: `FFFF` is the line number of the family in `base-families.txt` (0 = unknown), `DDDDD` the first-seen day since 2020-01-01. Built by `build-base.py`.
- **Line format:** `sha256|family|day` where `day` is the number of days since 2020-01-01.
- **Sites for the Hisn browser extension:** `domains.txt` (at most 4000: community reports and URLhaus by abuse.ch) and `sites-big.txt.gz` (the same sites first, then the [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists), up to 1.5 million). `sites-big.txt.gz` contains data from HaGeZi DNS Blocklists, licensed under the [GNU GPL v3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE); this file is distributed under the same license. Big shared hosts (Google, Microsoft, GitHub, Dropbox, Discord...) are never blocked as a whole.

No warranty: the list can contain mistakes. See the abuse.ch terms of use.

## Setup (maintainer)

1. Add a repository secret named `ABUSECH_AUTH_KEY` (Settings > Secrets and variables > Actions) holding the abuse.ch Auth-Key.
2. Open the Actions tab, enable workflows, and run **Update hash list** once.

## Community reports

Users of the Hisn app can report, from inside the app, a malicious file that is not in the list yet, or a false alarm.
The app opens a pre-filled issue form in the browser; the user reviews it and submits it with their own GitHub account.
Only the file's SHA256 hash, size, signer and the reason it was flagged are sent: never the file, its location or the user's name.

A report alone changes nothing. A maintainer reviews it (for example by looking the hash up on VirusTotal) and adds a label:

- `confirmed-malware`: the hash is added to `community/malware.txt` and published to everyone with the next daily list.
- `confirmed-safe`: the hash is added to `community/safe.txt` and is never published, even if the data source lists it (fixes a false alarm for everyone).

The **Community reports** workflow does this automatically and closes the issue. Only people with write access can add labels.
