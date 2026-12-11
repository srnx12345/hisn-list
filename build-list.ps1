# Builds the published hash list from MalwareBazaar's "recent" export.
# Input:  recent.csv (downloaded by the workflow with the secret Auth-Key; this script never sees the key)
#         the previously published full list (optional), to accumulate one year of hashes
# Output: full.txt.gz   every hash of the last year           (line: sha256|family|day)
#         recent.txt.gz hashes added in the last 14 days      (same line format)
#         info.json     counts and update time
# "day" = days since 2020-01-01 (UTC). Works on PowerShell 7 (GitHub runner) and Windows PowerShell 5.1.
param([Parameter(Mandatory = $true)][string]$CsvPath, [string]$PrevFull = '', [Parameter(Mandatory = $true)][string]$OutDir, [int]$KeepDays = 365, [int]$RecentDays = 14)
$ErrorActionPreference = 'Stop'
$today = [int]([datetime]::UtcNow - [datetime]'2020-01-01').TotalDays
function Read-GzLines([string]$path) {
    $fs = [IO.File]::OpenRead($path); $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress); $sr = New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)
    try { while ($null -ne ($l = $sr.ReadLine())) { $l } } finally { $sr.Dispose(); $gz.Dispose(); $fs.Dispose() }
}
function Write-GzLines([string]$path, $lines) {
    $fs = [IO.File]::Create($path); $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionLevel]::Optimal); $sw = New-Object IO.StreamWriter($gz, (New-Object Text.UTF8Encoding $false)); $sw.NewLine = "`n"
    try { foreach ($l in $lines) { $sw.WriteLine($l) } } finally { $sw.Dispose(); $gz.Dispose(); $fs.Dispose() }
}
$map = New-Object 'System.Collections.Generic.Dictionary[string,string]'
if ($PrevFull -and (Test-Path -LiteralPath $PrevFull)) {
    foreach ($l in Read-GzLines $PrevFull) { if ($l -match '^([0-9a-f]{64})\|([^|]{0,40})\|(\d{5})$' -and ($today - [int]$Matches[3]) -le $KeepDays) { $map[$Matches[1]] = "$($Matches[2])|$($Matches[3])" } }
}
$kept = $map.Count; $sigCol = 8; $seen = 0; $added = 0
foreach ($l in [IO.File]::ReadLines((Resolve-Path -LiteralPath $CsvPath).Path)) {
    if ($l -match '^#\s*"first_seen') { $cols = @($l.TrimStart('#', ' ') -split '","' | ForEach-Object { $_.Trim('"', ' ') }); $i = [array]::IndexOf($cols, 'signature'); if ($i -ge 0) { $sigCol = $i }; continue }
    if ($l -notmatch '^"[^"]*", ?"([0-9a-f]{64})"') { continue }
    $h = $Matches[1]; $seen++; $parts = $l -split '", ?"'
    $sig = if ($parts.Count -gt $sigCol) { $parts[$sigCol].Trim('"', ' ') } else { '' }; if ($sig -in '', 'n/a') { $sig = '' }
    $sig = ($sig -replace '[^\w .\-]', ''); if ($sig.Length -gt 40) { $sig = $sig.Substring(0, 40) }
    if (-not $map.ContainsKey($h)) { $map[$h] = "$sig|$('{0:D5}' -f $today)"; $added++ }
}
# A bad download (error page, empty file) must never replace a good published list
if ($seen -eq 0) { throw "No hashes found in $CsvPath - refusing to publish." }
$keys = New-Object string[] $map.Count; $map.Keys.CopyTo($keys, 0); [Array]::Sort($keys, [StringComparer]::Ordinal)
New-Item -ItemType Directory $OutDir -Force | Out-Null; $OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$full = New-Object System.Collections.Generic.List[string]; $recent = New-Object System.Collections.Generic.List[string]
foreach ($k in $keys) { $v = $map[$k]; $line = "$k|$v"; $full.Add($line); if (($today - [int]$v.Substring($v.Length - 5)) -le $RecentDays) { $recent.Add($line) } }
Write-GzLines (Join-Path $OutDir 'full.txt.gz') $full
Write-GzLines (Join-Path $OutDir 'recent.txt.gz') $recent
$info = [ordered]@{ updated = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); total = $full.Count; recent = $recent.Count; added = $added; source = 'MalwareBazaar (abuse.ch)' }
[IO.File]::WriteAllText((Join-Path $OutDir 'info.json'), ($info | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
"kept=$kept csv=$seen added=$added total=$($full.Count) recent=$($recent.Count)"
