<#
.SYNOPSIS
  Starts the identity lab's Keycloak in Docker and connects it to Entra (f360lab) as a SAML service provider.

.DESCRIPTION
  1. Writes lab/idlab/.local/keycloak.env with a random first-start admin password (only if it does not exist).
  2. Runs: docker compose --profile keycloak up -d keycloak   (http://localhost:8081, realm f360-lab)
  3. Waits for Keycloak to be ready.
  4. Creates or updates the SAML identity provider "entra-saml" from the Entra federation metadata of
     LAB-Keycloak-SAML, plus attribute mappers for email, first name and last name.

  Read-only toward Entra: it only downloads public federation metadata. Nothing in the tenant changes.
  The Entra side (LAB-Keycloak-SAML) is created by lab/terraform (output keycloak_saml_client_id).

.PARAMETER TenantId
  The lab tenant ID.

.PARAMETER AppId
  Client ID of LAB-Keycloak-SAML (Terraform output keycloak_saml_client_id).

.EXAMPLE
  cd <your clone of this repository>
  ./lab/idlab/Start-F360Keycloak.ps1 -TenantId <lab tenant id> -AppId <keycloak_saml_client_id>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [guid] $TenantId,
    [Parameter(Mandatory)] [guid] $AppId
)

$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
Set-Location $repo

$base = 'http://localhost:8081'
$realm = 'f360-lab'
$alias = 'entra-saml'
$spEntityId = "api://$TenantId/f360-keycloak-saml"
$metadataUrl = "https://login.microsoftonline.com/$TenantId/federationmetadata/2007-06/federationmetadata.xml?appid=$AppId"

# ---- 1. admin password (first start only; Keycloak ignores it once the admin exists)
$localDir = Join-Path $repo 'lab/idlab/.local'
$envFile = Join-Path $localDir 'keycloak.env'
if (-not (Test-Path $envFile)) {
    New-Item -ItemType Directory -Force $localDir | Out-Null
    $bytes = [byte[]]::new(24); [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $pw = [Convert]::ToBase64String($bytes) -replace '[+/=]', 'x'
    Set-Content -Path $envFile -Encoding ascii -Value @("KC_BOOTSTRAP_ADMIN_USERNAME=admin", "KC_BOOTSTRAP_ADMIN_PASSWORD=$pw")
    Write-Host "Wrote $envFile (Keycloak admin password, never committed)."
}
$kv = @{}
Get-Content $envFile | ForEach-Object { $k, $v = $_ -split '=', 2; $kv[$k] = $v }

# ---- 2. start
Write-Host 'Starting Keycloak (first start downloads the image and takes about a minute)...'
docker compose --profile keycloak up -d keycloak
if ($LASTEXITCODE -ne 0) { throw 'docker compose failed. Is Docker Desktop running?' }

# ---- 3. wait
$deadline = (Get-Date).AddMinutes(4)
do {
    Start-Sleep -Seconds 3
    try { $ok = (Invoke-WebRequest "$base/realms/$realm/.well-known/openid-configuration" -UseBasicParsing -TimeoutSec 5).StatusCode -eq 200 } catch { $ok = $false }
    Write-Host -NoNewline '.'
} until ($ok -or (Get-Date) -gt $deadline)
Write-Host ''
if (-not $ok) { throw "Keycloak did not answer on $base within 4 minutes. Check: docker compose --profile keycloak logs keycloak" }

# ---- 4. identity provider
$token = (Invoke-RestMethod -Method Post "$base/realms/master/protocol/openid-connect/token" -Body @{
        grant_type = 'password'; client_id = 'admin-cli'
        username = $kv['KC_BOOTSTRAP_ADMIN_USERNAME']; password = $kv['KC_BOOTSTRAP_ADMIN_PASSWORD']
    }).access_token
$h = @{ Authorization = "Bearer $token" }
$admin = "$base/admin/realms/$realm"

Write-Host "Reading Entra federation metadata for app $AppId..."
$imported = Invoke-RestMethod -Method Post "$admin/identity-provider/import-config" -Headers $h -ContentType 'application/json' `
    -Body (@{ providerId = 'saml'; fromUrl = $metadataUrl } | ConvertTo-Json)

$config = @{}
$imported.PSObject.Properties | ForEach-Object { $config[$_.Name] = [string]$_.Value }
$config['entityId'] = $spEntityId                 # what Keycloak sends as <Issuer>; must match the Entra Identifier
$config['nameIDPolicyFormat'] = 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress'
$config['principalType'] = 'SUBJECT'
$config['postBindingResponse'] = 'true'
$config['postBindingAuthnRequest'] = 'false'      # HTTP-Redirect binding, like the Entra My Apps flow
$config['validateSignature'] = 'true'
$config['syncMode'] = 'FORCE'

$idp = @{
    alias = $alias; displayName = 'Entra ID (f360lab)'; providerId = 'saml'; enabled = $true
    trustEmail = $true; firstBrokerLoginFlowAlias = 'first broker login'; config = $config
} | ConvertTo-Json -Depth 5

$exists = $true
try { Invoke-RestMethod "$admin/identity-provider/instances/$alias" -Headers $h | Out-Null } catch { $exists = $false }
if ($exists) {
    Invoke-RestMethod -Method Put "$admin/identity-provider/instances/$alias" -Headers $h -ContentType 'application/json' -Body $idp | Out-Null
    Write-Host "Updated identity provider $alias."
} else {
    Invoke-RestMethod -Method Post "$admin/identity-provider/instances" -Headers $h -ContentType 'application/json' -Body $idp | Out-Null
    Write-Host "Created identity provider $alias."
}

$claims = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims'
$mappers = @(
    @{ name = 'email'; attr = "$claims/emailaddress"; user = 'email' },
    @{ name = 'first name'; attr = "$claims/givenname"; user = 'firstName' },
    @{ name = 'last name'; attr = "$claims/surname"; user = 'lastName' }
)
$have = @(Invoke-RestMethod "$admin/identity-provider/instances/$alias/mappers" -Headers $h | ForEach-Object name)
foreach ($m in $mappers) {
    if ($have -contains $m.name) { continue }
    $body = @{
        name = $m.name; identityProviderAlias = $alias; identityProviderMapper = 'saml-user-attribute-idp-mapper'
        config = @{ syncMode = 'INHERIT'; 'attribute.name' = $m.attr; 'user.attribute' = $m.user }
    } | ConvertTo-Json -Depth 4
    Invoke-RestMethod -Method Post "$admin/identity-provider/instances/$alias/mappers" -Headers $h -ContentType 'application/json' -Body $body | Out-Null
}

Write-Host ''
Write-Host 'Keycloak is ready.'
Write-Host "  Test sign-in : $base/realms/$realm/account   -> click 'Entra ID (f360lab)'"
Write-Host "  Admin console: $base/admin/master/console/#/$realm   (user admin, password in lab/idlab/.local/keycloak.env)"
Write-Host "  SP metadata  : $base/realms/$realm/broker/$alias/endpoint/descriptor"
