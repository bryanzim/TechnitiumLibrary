param([string]$Msg, [string[]]$Files)
$g = 'c:\git\cmd\git.exe'
Set-Location 'f:\Git\TechnitiumLibrary'
$mf = Join-Path $env:TEMP ('cm-' + [guid]::NewGuid().ToString('n') + '.txt')
[IO.File]::WriteAllText($mf, $Msg.TrimEnd() + "`n")
& $g add -- $Files
$tree = (& $g write-tree).Trim()
$parent = (& $g rev-parse HEAD).Trim()
$c = (& $g commit-tree $tree -p $parent -F $mf).Trim()
& $g update-ref HEAD $c
Remove-Item $mf -ErrorAction SilentlyContinue
& $g log -1 --oneline
