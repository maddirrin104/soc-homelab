$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$reportDirectory = Join-Path $repo 'incident-reports'
$coverage = [ordered]@{
    'IR-01' = @{ Detections = @(1, 2); Scenarios = @(1, 2) }
    'IR-02' = @{ Detections = @(3, 4, 5); Scenarios = @(3, 4) }
    'IR-03' = @{ Detections = @(6, 7); Scenarios = @(5) }
    'IR-04' = @{ Detections = @(8, 9, 10, 11, 12); Scenarios = @(6, 7, 8) }
}

# Read only the four reports and their shared and per-case Markdown evidence.
$reports = @($coverage.Keys | ForEach-Object {
    Get-Item -LiteralPath (Join-Path $reportDirectory "$_.md")
})
$evidence = @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.md')
foreach ($case in $coverage.Keys) {
    $evidence += Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $case) -File -Filter '*.md'
}

function Get-MarkdownProse([string] $text) {
    # SPL contains regexes which resemble Markdown link targets; ignore fenced code.
    [regex]::Replace($text, '(?ms)^ {0,3}(\x60{3,}|~{3,})[^\n]*\n.*?^ {0,3}\1[ \t]*(?:\n|$)', '')
}

function Get-MarkdownAnchors([string] $text) {
    $seen = @{}
    foreach ($heading in [regex]::Matches($text, '(?m)^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$')) {
        $title = $heading.Groups[1].Value.Trim().ToLowerInvariant()
        $slug = ($title -replace '[^\p{L}\p{N} _-]', '') -replace ' ', '-'
        if ($seen.ContainsKey($slug)) {
            $seen[$slug]++
            "$slug-$($seen[$slug])"
        } else {
            $seen[$slug] = 0
            $slug
        }
    }
}

function Assert-Coverage($text, $pattern, $expected, $label) {
    $found = @([regex]::Matches($text, $pattern) |
        ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique)
    if (($found -join ',') -ne ($expected -join ',')) {
        throw "$label expected $($expected -join ','); found $($found -join ',')."
    }
}

$localLinks = 0
$externalLinks = 0
$triggerCount = 0
$knownIds = @{}
$anchorCache = @{}
$secrets = '(?im)(?:Authorization\s*:\s*(?:Bearer|Basic)\s+\S+|Set-Cookie\s*:\s*\S+|splunkweb_csrf_token_\w+|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[baprs]-[0-9A-Za-z-]{12,}|AKIA[0-9A-Z]{16})\b|(?:password|token|api[_-]?key|secret)\s*[:=]\s*["\x27][^"\x27\r\n]+["\x27]|(?:[-/]EncodedCommand\s+)[A-Za-z0-9+/]{12,}={0,2})'

foreach ($file in ($reports + $evidence)) {
    $text = [IO.File]::ReadAllText($file.FullName) -replace '\r\n', "\n"
    if (-not $text.Trim() -or $text -match '(?m)[ \t]+$|^(?:<<<<<<<|>>>>>>>)(?: |$)') {
        throw "Empty document, trailing whitespace or conflict marker: $($file.FullName)"
    }
    if ($text -match $secrets) {
        throw "Potential secret in $($file.FullName); inspect locally without printing the match."
    }
    $prose = Get-MarkdownProse $text
    foreach ($entry in [regex]::Matches($prose, '(?m)^#{2,3} (EV-IR\d{2}-\d{2})$')) {
        $id = $entry.Groups[1].Value
        if ($knownIds.ContainsKey($id)) { throw "Duplicate evidence ID: $id" }
        $knownIds[$id] = $file.FullName
    }
    if ($file.Name -eq 'alerts.md') {
        $triggerCount += [regex]::Matches($prose, '(?m)^\*\*DET-\d{2} .+ \u2014 trigger \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ').Count
    }

    foreach ($link in [regex]::Matches($prose, '\[(?<label>[^\]\r\n]+)\]\((?<target>[^)\r\n]+)\)')) {
        $dest = $link.Groups['target'].Value.Trim('<', '>')
        if ($dest -match '^https?://') {
            $externalLinks++
            continue
        }
        $path, $anchor = $dest -split '#', 2
        $target = $file.FullName
        if ($path) { $target = Join-Path $file.DirectoryName ([Uri]::UnescapeDataString($path)) }
        if (-not (Test-Path -LiteralPath $target)) {
            throw "Broken link in $($file.Name): $dest"
        }
        if ($anchor) {
            $resolved = (Resolve-Path -LiteralPath $target).Path
            if (-not $anchorCache.ContainsKey($resolved)) {
                $targetText = [IO.File]::ReadAllText($resolved) -replace '\r\n', "\n"
                $anchorCache[$resolved] = @(Get-MarkdownAnchors (Get-MarkdownProse $targetText))
            }
            if ($anchorCache[$resolved] -cnotcontains [Uri]::UnescapeDataString($anchor)) {
                throw "Broken anchor in $($file.Name): $dest"
            }
        }
        $localLinks++
    }

    if ($file.Directory.FullName -ne $reportDirectory) { continue }
    $required = $coverage[$file.BaseName]
    Assert-Coverage $prose '\bDET-(\d{2})\b' $required.Detections "$($file.BaseName) detection coverage"
    Assert-Coverage $prose '\bS(0[1-8])\b' $required.Scenarios "$($file.BaseName) scenario coverage"
    Assert-Coverage $prose '(?m)^## (\d+)\.' (1..11) "$($file.BaseName) section coverage"

    $timeline = [regex]::Match($prose, '(?ms)^## 4\. .*?\n(.*?)(?=^## 5\.)').Groups[1].Value
    $rows = [regex]::Matches($timeline, '(?m)^\| (20\d{2}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)(?:\u2013((?:20\d{2}-\d\d-\d\dT)?\d\d:\d\d:\d\d(?:\.\d+)?Z))?')
    if (-not $rows.Count) { throw "No UTC timeline rows in $($file.Name)" }
    $previous = [DateTimeOffset]::MinValue
    foreach ($row in $rows) {
        $instant = [DateTimeOffset]::Parse($row.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
        if ($instant -lt $previous) { throw "Timeline is out of order in $($file.Name)" }
        $previous = $instant
        if ($row.Groups[2].Success) {
            $end = $row.Groups[2].Value
            if ($end -notmatch '^20\d{2}-') { $end = $row.Groups[1].Value.Substring(0, 11) + $end }
            if ([DateTimeOffset]::Parse($end, [Globalization.CultureInfo]::InvariantCulture) -lt $instant) {
                throw "Timeline range ends before it begins in $($file.Name)"
            }
        }
    }
}

if ($reports.Count -ne 4 -or $triggerCount -ne 23 -or $knownIds.Count -ne 39) {
    throw "Found $($reports.Count) reports, $triggerCount original triggers and $($knownIds.Count) evidence IDs; expected 4, 23 and 39."
}
foreach ($case in $coverage.Keys) {
    $prefix = 'EV-' + $case.Replace('-', '')
    $expected = switch ($case) { 'IR-01' { 8 }; 'IR-02' { 8 }; 'IR-03' { 6 }; 'IR-04' { 17 } }
    for ($i = 1; $i -le $expected; $i++) {
        $id = "$prefix-{0:00}" -f $i
        if (-not $knownIds.ContainsKey($id)) { throw "Missing evidence ID: $id" }
    }
}

& git -C $repo diff --check HEAD
if ($LASTEXITCODE -ne 0) { throw 'git diff --check HEAD failed.' }

Write-Output "PASS: 4 reports; 12 detections; 8 scenarios; $triggerCount original trigger entries; $($knownIds.Count) unique evidence IDs; $localLinks local links and anchors; $externalLinks external reference(s) identified; timeline, credential and whitespace checks passed."
