$lines = @()
Get-Content exports.txt | ForEach-Object {
    if ($_ -match '^\s+(\d+)\s+[0-9A-F]+\s+[0-9A-F]+\s+([^\s=]+)') {
        $name = $matches[2]
        $ord  = $matches[1]
        $lines += ('#pragma comment(linker, "/export:' + $name + '=msvcp60_orig.' + $name + ',@' + $ord + '")')
    }
}
[System.IO.File]::WriteAllLines('exports.inc', $lines, (New-Object System.Text.UTF8Encoding $false))
