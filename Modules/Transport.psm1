#requires -Version 5.1
Import-Module (Join-Path $PSScriptRoot 'Logging.psm1') -Scope Local

function Get-SyncBaseUrl([string]$Value) {
    $url = [uri]$Value
    if (!$url.IsAbsoluteUri -or $url.Scheme -ne 'https' -or $url.UserInfo -or $url.Query -or $url.Fragment) {
        throw 'Expected an absolute HTTPS URL without credentials, query or fragment.'
    }
    return $Value.TrimEnd('/')
}

function Invoke-SyncRequest {
    param($Run, $Uri, $Method='GET', $Headers=@{}, $Body, $ContentType='application/json', [switch]$Raw, [switch]$ReadOnly)
    $ProgressPreference='SilentlyContinue'
    $params=@{Uri=$Uri;Method=$Method;Headers=$Headers;UseBasicParsing=$true;MaximumRedirection=0;TimeoutSec=90;ErrorAction='Stop'}
    if ($null -ne $Body) {
        $params.ContentType=$ContentType
        if ($Body -is [string]) { $params.Body=$Body }
        else { $params.Body=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Body -Depth 20 -Compress)) }
    }
    for ($attempt=0; ; $attempt++) {
        try { $result=Invoke-WebRequest @params; break }
        catch {
            $code=[int]$_.Exception.Response.StatusCode
            if (($Method -ne 'GET' -and !$ReadOnly) -or $attempt -ge 3 -or $code -notin 429,500,502,503,504) { throw }
            $delay=if ($code -eq 429) {60} else {@(5,10,20)[$attempt]}
            Write-SyncLog $Run "HTTP $code on inventory read. Retrying in $delay seconds." WARN
            Start-Sleep -Seconds $delay
        }
    }
    if ([int]$result.StatusCode -lt 200 -or [int]$result.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
    if ($Raw) { return $result }
    $text=$result.Content
    if ($text -is [byte[]]) { $text=[Text.Encoding]::UTF8.GetString($text) }
    if ([string]::IsNullOrWhiteSpace($text)) { throw 'Expected JSON.' }
    # Wrapping keeps single-object and empty arrays intact on Windows PowerShell 5.1.
    $wrapper=ConvertFrom-Json -InputObject ('{"data":' + $text + '}') -ErrorAction Stop
    return ,$wrapper.data
}
Export-ModuleMember -Function Get-SyncBaseUrl,Invoke-SyncRequest
