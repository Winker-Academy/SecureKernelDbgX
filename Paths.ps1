function Get-SkInprocPath {
    param([Parameter(Mandatory)][string]$EngineDirectory, [Parameter(Mandatory)][string]$DllPath)
    $engine = [IO.Path]::GetFullPath($EngineDirectory).TrimEnd('\') + '\'
    $target = [IO.Path]::GetFullPath($DllPath)
    if (-not [string]::Equals([IO.Path]::GetPathRoot($engine), [IO.Path]::GetPathRoot($target), [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The EXDI adapter must be on the same drive as the debugger engine for this launcher.'
    }
    # WinDbg prefixes Inproc with its engine directory, including for absolute input.
    # Use Uri for Windows PowerShell 5.1 compatibility (Path.GetRelativePath is absent).
    $relative = [Uri]::UnescapeDataString(([Uri]$engine).MakeRelativeUri([Uri]$target).ToString()).Replace('/', '\')
    if ($relative.IndexOfAny([char[]]'",;') -ge 0 -or [IO.Path]::IsPathRooted($relative)) {
        throw 'The adapter path cannot be represented safely in the EXDI option string.'
    }
    $resolved = [IO.Path]::GetFullPath([IO.Path]::Combine($engine, $relative))
    if (-not [string]::Equals($resolved, $target, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'EXDI relative path did not resolve to the adapter DLL.'
    }
    return $relative
}
