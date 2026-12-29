<#
.SYNOPSIS
  Panel uchun AD ni tayyorlaydi: superadmin va kuzatuvchi guruhlari, servis akkaunt, OU huquqlari va keytab.
.DESCRIPTION
  DC da, Domain Admin sifatida bir marta ishga tushiriladi. Mavjud userlarga tegmaydi.
  Qayta ishga tushirilsa, servis akkaunt paroli yangilanadi va eski keytab ishlamay qoladi.
  -EnableApi: API uchun qo'shimcha huquqlar (user ma'lumotlarini o'zgartirish, blokdan chiqarish,
  OU ichidagi guruhlarga a'zo qo'shish). API da faqat o'qish, yaratish, disable va parol kerak bo'lsa, shart emas.
.EXAMPLE
  .\setup-ad.ps1 -PanelHost panel.domain.local -ManagedOU "OU=Xodimlar,DC=domain,DC=local" -ServiceOU "OU=Servis,DC=domain,DC=local" -AdminUser bek
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]   $PanelHost,
    [Parameter(Mandatory)] [string[]] $ManagedOU,
    [Parameter(Mandatory)] [string]   $ServiceOU,
    [string[]] $AdminUser = @(),
    [string[]] $ViewerUser = @(),
    [switch] $EnableApi,
    [string] $GroupName   = 'AD-Panel-Admins',
    [string] $ViewerGroup = 'AD-Panel-Viewers',
    [string] $AccountName = 'svc-adpanel',
    [string] $KeytabPath  = "$PWD\adpanel.keytab"
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

function Invoke-Native([string] $Exe, [string[]] $Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe xato bilan tugadi (kod $LASTEXITCODE)" }
}

$domain    = Get-ADDomain
$realm     = $domain.DNSRoot.ToUpper()
$account   = "$($domain.NetBIOSName)\$AccountName"
$principal = "HTTP/$($PanelHost.ToLower())@$realm"

# Avval hamma OU borligini tekshiramiz, keyin o'zgartiramiz
foreach ($ou in $ManagedOU + $ServiceOU) { $null = Get-ADObject -Identity $ou }
foreach ($ou in $ManagedOU) {
    if ($ServiceOU -eq $ou -or $ServiceOU.ToLower().EndsWith(",$($ou.ToLower())")) {
        throw "Servis akkaunt panel boshqaradigan OU ichida turmasin: $ou"
    }
}

Write-Host "1/4 Guruhlar: $GroupName, $ViewerGroup"
if (-not (Get-ADGroup -Filter "SamAccountName -eq '$GroupName'")) {
    New-ADGroup -Name $GroupName -SamAccountName $GroupName -GroupScope Global -Path $ServiceOU `
        -Description 'AD web-panel superadminlari'
}
if (-not (Get-ADGroup -Filter "SamAccountName -eq '$ViewerGroup'")) {
    New-ADGroup -Name $ViewerGroup -SamAccountName $ViewerGroup -GroupScope Global -Path $ServiceOU `
        -Description 'AD web-panel kuzatuvchilari (faqat ko''rish)'
}
if ($AdminUser) { Add-ADGroupMember -Identity $GroupName -Members $AdminUser }
if ($ViewerUser) { Add-ADGroupMember -Identity $ViewerGroup -Members $ViewerUser }

Write-Host "2/4 Servis akkaunt: $AccountName"
if (-not (Get-ADUser -Filter "SamAccountName -eq '$AccountName'")) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = ConvertTo-SecureString ('aA1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
    New-ADUser -Name $AccountName -SamAccountName $AccountName -Path $ServiceOU -AccountPassword $password `
        -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true `
        -Description 'AD web-panel servis akkaunti'
}
Set-ADUser -Identity $AccountName -KerberosEncryptionType AES256

Write-Host '3/4 OU huquqlari'
foreach ($ou in $ManagedOU) {
    # Faqat: user yaratish, parol o'rnatish, enable/disable. O'chirish (delete) huquqi berilmaydi.
    Invoke-Native dsacls.exe @($ou, '/I:T', '/G', "${account}:CC;user") | Out-Null
    Invoke-Native dsacls.exe @($ou, '/I:S', '/G', "${account}:CA;Reset Password;user",
        "${account}:WP;userAccountControl;user", "${account}:WP;pwdLastSet;user") | Out-Null
    if ($EnableApi) {
        $grants = 'givenName', 'sn', 'displayName', 'mail', 'title', 'department', 'telephoneNumber', 'description',
            'lockoutTime' | ForEach-Object { "${account}:WP;$_;user" }
        Invoke-Native dsacls.exe (@($ou, '/I:S', '/G') + $grants + "${account}:WP;member;group") | Out-Null
    }
    Write-Host "    $ou"
}

Write-Host "4/4 Keytab: $KeytabPath"
Invoke-Native ktpass.exe @('-princ', $principal, '-mapuser', $account, '-crypto', 'AES256-SHA1',
    '-ptype', 'KRB5_NT_PRINCIPAL', '+rndPass', '-out', $KeytabPath)

Write-Host ''
Write-Host "Tayyor. $KeytabPath faylini panel serveriga ko'chiring va bu yerdan o'chiring."
Write-Host "Bu fayl parol bilan teng: uni email yoki chat orqali yubormang."
