#!/usr/bin/env python3
# Builds Hisn's weekly "base" hash database from MalwareBazaar's full archive and ThreatFox's full export
# (published with abuse.ch's permission), merged with the daily list (full.txt.gz) and the community lists.
#
# The output is already in the client's own on-disk format, so Hisn only downloads, checks and swaps it:
#   base.db.gz         sorted fixed-width lines "sha256|FFFF|DDDDD\n" (76 bytes each)
#                      FFFF = family id (line number in base-families.txt, 0 = unknown), DDDDD = first-seen day since 2020-01-01
#   base-families.txt  one family name per line
#   base-info.json     version, counts, sha256 of base.db.gz, and what each source gave (to check a build)
#
#   build-base.py --need-rebuild <base-info.json>   exit 0 if the base is missing or older than 6 days, else 1
#   build-base.py --build <input-dir> <out-dir> [--prev-full out/full.txt.gz] [--community community]
import sys, os, io, csv, gzip, json, zipfile, re, hashlib, datetime

EPOCH = datetime.date(2020, 1, 1)
TODAY = (datetime.datetime.now(datetime.timezone.utc).date() - EPOCH).days
HEX = re.compile(r'^[0-9a-f]{64}$')
# file types that cannot run on Windows: not useful to a Windows scanner, and they would only make the file bigger
SKIP_TYPES = {'elf', 'apk', 'sh', 'dex', 'macho', 'mach-o', 'dmg', 'deb', 'rpm', 'ipa', 'so', 'arm', 'mips', 'aarch64'}
MIN_MB_ROWS = int(os.environ.get('HISN_MIN_ROWS', '100000'))   # a smaller MalwareBazaar archive means a bad download: the previous base is kept
csv.field_size_limit(10 ** 7)

def day_of(s):
    try:
        return max(1, min(TODAY, (datetime.date.fromisoformat(str(s).strip()[:10]) - EPOCH).days))
    except Exception:
        return TODAY

def clean(sig):
    raw = str(sig or '').strip()
    if raw.lower() in ('', 'n/a', 'na', 'none', 'null', 'unknown', '-'):
        return ''
    sig = re.sub(r'[^\w .\-]', '', raw).strip()
    if not sig:
        return ''
    return sig[:40]

def text_lines(path):
    """Lines of a CSV/JSON that may be zipped, gzipped or plain."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            name = max(z.namelist(), key=lambda n: z.getinfo(n).file_size)
            with z.open(name) as f:
                for raw in io.TextIOWrapper(f, encoding='utf-8', errors='replace'):
                    yield raw.rstrip('\r\n')
        return
    opener = gzip.open if open(path, 'rb').read(2) == b'\x1f\x8b' else open
    with opener(path, 'rt', encoding='utf-8', errors='replace') as f:
        for raw in f:
            yield raw.rstrip('\r\n')

def read_csv(path, want, report):
    """Rows of an abuse.ch CSV as dicts. The header is the last '#' comment line that names the columns."""
    header = None; rows = 0
    for line in text_lines(path):
        if not line:
            continue
        if line.startswith('#'):
            body = line.lstrip('#').strip()
            if any(w in body for w in want):
                header = [c.strip().strip('"') for c in next(csv.reader([body], skipinitialspace=True))]
                report['header'] = header
            continue
        rec = next(csv.reader([line], skipinitialspace=True), None)
        if not rec:
            continue
        rows += 1
        yield dict(zip(header, rec)) if header else {str(i): v for i, v in enumerate(rec)}
    report['rows'] = rows

def first_existing(folder, prefix):
    for n in sorted(os.listdir(folder)):
        if n.startswith(prefix) and os.path.getsize(os.path.join(folder, n)) > 0:
            return os.path.join(folder, n)
    return None

def build(inp, out, prev_full, community):
    info = {'version': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d'), 'built': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'sources': {}}
    entries = {}   # sha256 -> [family, day]

    # 1) MalwareBazaar full archive: first_seen_utc, sha256_hash, ..., file_type_guess, ..., signature
    mb = first_existing(inp, 'mb-')
    rep = {'file': os.path.basename(mb) if mb else None}
    if mb:
        kept = skipped = 0
        for r in read_csv(mb, ('sha256_hash', 'first_seen'), rep):
            h = (r.get('sha256_hash') or r.get('1') or '').strip().lower()
            if not HEX.match(h):
                continue
            ftype = (r.get('file_type_guess') or r.get('file_type') or r.get('6') or '').strip().lower()
            if ftype in SKIP_TYPES:
                skipped += 1; continue
            entries[h] = [clean(r.get('signature') or r.get('8')), day_of(r.get('first_seen_utc') or r.get('0'))]
            kept += 1
        rep.update(kept=kept, skipped_non_windows=skipped)
    info['sources']['malwarebazaar'] = rep
    if rep.get('kept', 0) < MIN_MB_ROWS:
        print('MalwareBazaar archive gave', rep.get('kept', 0), 'hashes: too few, refusing to build a base', file=sys.stderr)
        print(json.dumps(info, ensure_ascii=False))
        return 2

    # 2) ThreatFox full export (CSV or JSON): only file hashes
    tf = first_existing(inp, 'tf-')
    rep = {'file': os.path.basename(tf) if tf else None}
    if tf:
        added = 0
        def take(h, fam, seen):
            nonlocal added
            h = (h or '').strip().lower()
            if HEX.match(h) and h not in entries:
                entries[h] = [clean(fam), day_of(seen)]; added += 1
        if 'json' in tf:
            data = json.loads('\n'.join(text_lines(tf)))
            items = data.values() if isinstance(data, dict) else data
            for v in items:
                for e in (v if isinstance(v, list) else [v]):
                    if isinstance(e, dict) and e.get('ioc_type') == 'sha256_hash':
                        take(e.get('ioc_value'), e.get('malware_printable'), e.get('first_seen_utc'))
        else:
            for r in read_csv(tf, ('ioc_value', 'ioc_type'), rep):
                if (r.get('ioc_type') or '').strip() == 'sha256_hash':
                    take(r.get('ioc_value'), r.get('malware_printable'), r.get('first_seen_utc'))
        rep['added'] = added
    info['sources']['threatfox'] = rep

    # 3) the daily list (one year of MalwareBazaar's recent exports + community additions)
    daily = 0
    if prev_full and os.path.exists(prev_full):
        for line in text_lines(prev_full):
            m = re.match(r'^([0-9a-f]{64})\|([^|]{0,40})\|(\d{5})$', line)
            if m and m.group(1) not in entries:
                entries[m.group(1)] = [clean(m.group(2)), int(m.group(3))]; daily += 1
    info['sources']['daily_list_added'] = daily

    # 4) community: confirmed malware is always in, confirmed safe is never in (this is how a false alarm is fixed for everyone)
    com_add = com_rm = 0
    if community and os.path.isdir(community):
        mf = os.path.join(community, 'malware.txt')
        if os.path.exists(mf):
            for line in open(mf, encoding='utf-8', errors='ignore'):
                m = re.match(r'^\s*([0-9a-fA-F]{64})(?:\s*\|\s*(.*))?\s*$', line)
                if m:
                    entries[m.group(1).lower()] = [clean(('Community ' + clean(m.group(2) or ''))[:40]), TODAY]; com_add += 1
        sf = os.path.join(community, 'safe.txt')
        if os.path.exists(sf):
            for line in open(sf, encoding='utf-8', errors='ignore'):
                m = re.match(r'^\s*([0-9a-fA-F]{64})', line)
                if m and entries.pop(m.group(1).lower(), None) is not None:
                    com_rm += 1
    info['sources']['community'] = {'added': com_add, 'removed_as_safe': com_rm}

    # families: the most common get ids first (the client format has room for 9999)
    counts = {}
    for fam, _ in entries.values():
        if fam:
            counts[fam] = counts.get(fam, 0) + 1
    fams = sorted(counts, key=lambda f: (-counts[f], f))[:9999]
    fid = {f: i + 1 for i, f in enumerate(fams)}

    os.makedirs(out, exist_ok=True)
    db = os.path.join(out, 'base.db.gz')
    with gzip.open(db, 'wb', compresslevel=9) as g:
        buf = []
        for h in sorted(entries):
            fam, day = entries[h]
            buf.append('%s|%04d|%05d\n' % (h, fid.get(fam, 0), day))
            if len(buf) >= 50000:
                g.write(''.join(buf).encode('ascii')); buf = []
        g.write(''.join(buf).encode('ascii'))
    with open(os.path.join(out, 'base-families.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(fams) + '\n')
    info['count'] = len(entries)
    info['families'] = len(fams)
    info['size'] = os.path.getsize(db)
    info['sha256'] = hashlib.sha256(open(db, 'rb').read()).hexdigest()
    with open(os.path.join(out, 'base-info.json'), 'w', encoding='utf-8') as f:
        json.dump(info, f, ensure_ascii=False, indent=1)
    print(json.dumps(info, ensure_ascii=False))
    return 0

def need_rebuild(path):
    try:
        v = json.load(open(path, encoding='utf-8')).get('version', '')
        age = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.date.fromisoformat(v)).days
        print('current base:', v, '(%d days old)' % age)
        return 0 if age >= 6 else 1
    except Exception:
        print('no current base')
        return 0

if __name__ == '__main__':
    a = sys.argv[1:]
    if a[:1] == ['--need-rebuild']:
        sys.exit(need_rebuild(a[1] if len(a) > 1 else ''))
    if a[:1] == ['--build'] and len(a) >= 3:
        opt = dict(zip(a[3::2], a[4::2]))
        sys.exit(build(a[1], a[2], opt.get('--prev-full'), opt.get('--community')))
    print(__doc__ or 'usage: see the header of this file'); sys.exit(64)
