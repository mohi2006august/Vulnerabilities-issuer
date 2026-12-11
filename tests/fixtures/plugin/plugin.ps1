# Test plugin: reports the request's protocol and whether GITHUB_TOKEN reached it.
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$leak = if ($env:GITHUB_TOKEN) { 'leaked' } else { 'clean' }
Write-Output ('{"title":"Protocol ' + $request.protocol + ' ' + $leak + '","location":{"file":"app.py","line":3},"severity":"medium"}')
