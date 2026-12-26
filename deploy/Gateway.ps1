$gatewayFields = 'PROD_AGW_PUBLIC_KEY_B64','PROD_S3_ENDPOINT','FALLBACK_S3_ENDPOINT','PREM_V1_ENDPOINT','FREE_V2_ENDPOINT','SANDBOX_AGW_PUBLIC_KEY_B64','SANDBOX_AGW_ENDPOINT','SANDBOX_S3_ENDPOINT'

function Import-DellrealGateway($Gateway) {
    foreach ($name in $gatewayFields) {
        $value = [string]$Gateway.$name
        if ([string]::IsNullOrWhiteSpace($value) -or $value -match '[^a-zA-Z0-9:/.,_ =+-]') {
            throw "Missing or invalid gateway setting $name"
        }
        if ($name.EndsWith('_PUBLIC_KEY_B64')) {
            try {
                $pem = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($value))
                if ($pem.Trim() -notmatch '(?s)^-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+\s+-----END PUBLIC KEY-----$') { throw 'Invalid PEM' }
            } catch { throw "Invalid gateway public key $name" }
        }
    }
    foreach ($name in $gatewayFields) {
        [Environment]::SetEnvironmentVariable($name, $Gateway.$name, 'Process')
    }
}

function Assert-DellrealGateway([string]$File, $Gateway) {
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $File -ErrorAction Stop).Path)
    $binary = [Text.Encoding]::ASCII.GetString($bytes)
    foreach ($name in $gatewayFields) {
        $value = [string]$Gateway.$name
        if ([string]::IsNullOrWhiteSpace($value) -or
            (!$binary.Contains($value) -and !$binary.Contains([Text.Encoding]::ASCII.GetString([Text.Encoding]::Unicode.GetBytes($value))))) {
            throw "Missing or mismatched $name in portable executable"
        }
    }
}
