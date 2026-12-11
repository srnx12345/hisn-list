# Hisn hash list

A small list of SHA256 hashes of recently seen malware, rebuilt once a day and used by the free **Hisn** security tool for Windows.

- **Data source:** [MalwareBazaar](https://bazaar.abuse.ch) by abuse.ch, published here with their permission.
- **What is published:** only SHA256 hashes, malware family names and the day each hash was added. No samples.
- **Files** (under the `list` release): `full.txt.gz` (last 12 months), `recent.txt.gz` (last 14 days), `info.json`.
- **Line format:** `sha256|family|day` where `day` is the number of days since 2020-01-01.

No warranty: the list can contain mistakes. See the abuse.ch terms of use.

## Setup (maintainer)

1. Add a repository secret named `ABUSECH_AUTH_KEY` (Settings > Secrets and variables > Actions) holding the abuse.ch Auth-Key.
2. Open the Actions tab, enable workflows, and run **Update hash list** once.
