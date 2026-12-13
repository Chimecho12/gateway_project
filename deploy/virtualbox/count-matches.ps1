# fix 6: result lines have two spaces after the arrow, so '-> match' patterns count nothing. Use \s+.
# Usage: .\count-matches.ps1 result.txt   (file saved from the multi-VM runner)
param([Parameter(Mandatory = $true)][string]$Path)
$arrow = [char]0x2192
$match = -join ([char]0xC77C, [char]0xCE58)      # Korean word for "match"
$mismatch = -join ([char]0xBD88, [char]0xC77C, [char]0xCE58)
$ok = (Select-String -Path $Path -Pattern "$arrow\s+$match" -Encoding UTF8).Count
$bad = (Select-String -Path $Path -Pattern "$arrow\s+$mismatch" -Encoding UTF8).Count
"match: $ok / $($ok + $bad)"
