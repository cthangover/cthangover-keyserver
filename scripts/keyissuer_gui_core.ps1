# Offline UI helpers. The CLI remains the only implementation of key generation.
Set-StrictMode -Version Latest

function Assert-IssuerText {
    param([string]$Value, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Value) -or [Text.Encoding]::UTF8.GetByteCount($Value) -gt 128 -or $Value -match '[\p{Cc}\p{Cf}]') {
        throw "$Label`: укажите непустой текст до 128 байт UTF-8 без управляющих символов."
    }
}

function ConvertTo-IssuerSections {
    param([string]$Text)
    $sections = @($Text -split '[,;\s]+' | Where-Object { $_ -ne '' } | Select-Object -Unique)
    if ($sections.Count -lt 1 -or $sections.Count -gt 32) { throw 'Укажите от 1 до 32 разделов каталога.' }
    foreach ($section in $sections) {
        if ($section -cnotmatch '^[a-z0-9*?][a-z0-9_.*?-]{0,63}$') {
            throw 'ID раздела или маска: до 64 символов a–z, 0–9, точка, дефис, подчёркивание; * — любое число символов, ? — один символ.'
        }
    }
    return ,([string[]]$sections)
}

function ConvertTo-IssuerArgument {
    param([AllowEmptyString()][string]$Value)
    # Quote the Windows argv directly; no cmd.exe, PowerShell evaluation or
    # replacement-string escaping is involved in user-supplied arguments.
    $builder = New-Object Text.StringBuilder
    $slash = [char]92
    $quote = [char]34
    $backslashes = 0
    [void]$builder.Append($quote)
    foreach ($character in $Value.ToCharArray()) {
        if ($character -eq $slash) { $backslashes++; continue }
        if ($character -eq $quote) {
            [void]$builder.Append($slash, ($backslashes * 2 + 1))
            [void]$builder.Append($quote)
        } else {
            [void]$builder.Append($slash, $backslashes)
            [void]$builder.Append($character)
        }
        $backslashes = 0
    }
    [void]$builder.Append($slash, ($backslashes * 2))
    [void]$builder.Append($quote)
    return $builder.ToString()
}

function Invoke-IssuerProcess {
    param([string]$Executable, [string[]]$Arguments)
    if (-not [IO.File]::Exists($Executable)) { throw 'Не найден bin/keyissuer.exe. Запустите build.bat.' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = [IO.Path]::GetFullPath($Executable)
    $start.Arguments = (($Arguments | ForEach-Object { ConvertTo-IssuerArgument $_ }) -join ' ')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = New-Object Text.UTF8Encoding($false)
    $start.StandardErrorEncoding = New-Object Text.UTF8Encoding($false)
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        [void]$process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw 'Генератор не завершился за 30 секунд. Проверьте файлы результата перед повторным выпуском.'
        }
        $outputText = $stdout.GetAwaiter().GetResult()
        $errorText = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            if ($errorText.Length -gt 1500) { $errorText = $errorText.Substring(0, 1500) }
            if ($errorText -match 'nickname .* is taken by another author') { throw 'Ник занят другим автором. Выберите другое имя; при продлении сохраните прежний ID автора.' }
            if ($errorText -match 'nickname .* is reserved') { throw 'Ник зарезервирован владельцем каталога. Выберите другое имя.' }
            throw ('Генератор отклонил операцию: ' + $errorText.Trim())
        }
        # stdout contains status and registry metadata, never a bearer.
        return $outputText
    } finally { $process.Dispose() }
}

function Get-IssuerRequest {
    param([string]$IssuerPath, [string]$UserName, [bool]$CanPublish, [string]$AuthorId,
          [string]$SectionsText, [bool]$Permanent, [Nullable[datetime]]$ExpiryDate, [string]$OutputPath, [bool]$Admin = $false,
          [string]$RegistryPath = '', [string]$Order = '', [string]$Receipt = '', [bool]$NewAuthor = $false,
          [bool]$ConsentPd = $false, [bool]$ConsentAds = $false, [string]$ConsentVersion = '',
          [string]$ConsentPolicy = '', [string]$ConsentAt = '')
    $consentTime = ''
    if ($ConsentPd -or $ConsentAds) {
        foreach ($value in @($ConsentVersion, $ConsentPolicy)) {
            if ($value -cnotmatch '^[\x20-\x7e]{1,32}$') { throw 'Укажите редакцию согласий и редакцию политики: от 1 до 32 печатных ASCII-символов.' }
        }
        $parsedAt = [DateTimeOffset]::MinValue
        if ($ConsentAt -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$' -or
            -not [DateTimeOffset]::TryParse($ConsentAt, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsedAt)) {
            throw 'Укажите время согласия из заказа в формате RFC3339, например 2026-11-10T12:30:00+03:00.'
        }
        if ($parsedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(5)) { throw 'Время согласия не может быть в будущем (допуск 5 минут).' }
        $consentTime = $parsedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", [Globalization.CultureInfo]::InvariantCulture)
    }
    $user = $UserName.Trim()
    Assert-IssuerText $user 'Имя пользователя'
    if ($Admin) { $CanPublish = $true; $SectionsText = '*' }
    $sections = ConvertTo-IssuerSections $SectionsText
    $author = ''
    if ($CanPublish) {
        $author = $AuthorId.Trim()
        if (-not $NewAuthor -and $author -cnotmatch '^[a-z0-9][a-z0-9_.-]{0,63}$') { throw 'Для публикации нужен постоянный ID автора: 1–64 символа a–z, 0–9, точка, дефис или подчёркивание; первый символ — буква или цифра.' }
        if (-not $NewAuthor -and -not $Admin -and $author -ceq 'admin') { throw 'ID автора «admin» зарезервирован для ключа администратора.' }
    }
    if ($Admin -and $Permanent) { throw 'Ключ администратора не может быть бессрочным: выберите последний день действия.' }
    $expiry = ''
    if (-not $Permanent) {
        if ($null -eq $ExpiryDate) { throw 'Выберите последний день действия ключа или включите «Бессрочный ключ».' }
        $lastSecond = [datetime]::SpecifyKind($ExpiryDate.Date.AddDays(1).AddSeconds(-1), [DateTimeKind]::Local)
        if ($lastSecond -le [datetime]::Now) { throw 'Дата окончания действия ключа уже прошла.' }
        $expiry = ([DateTimeOffset]$lastSecond).ToString('yyyy-MM-ddTHH:mm:sszzz', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ([string]::IsNullOrWhiteSpace($IssuerPath) -or -not [IO.File]::Exists($IssuerPath)) { throw 'Выберите существующий issuer.json офлайн-генератора.' }
    if ([string]::IsNullOrWhiteSpace($OutputPath) -or [IO.Path]::GetExtension($OutputPath) -ine '.token') { throw 'Выберите путь нового файла с расширением .token.' }
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { $RegistryPath = Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($IssuerPath))) 'registry.json' }
    foreach ($value in @($Order, $Receipt)) {
        if ($value.Length -gt 64 -or $value -match '[^\x20-\x7e]') { throw 'Номер заказа и чека: до 64 печатных ASCII-символов.' }
    }
    if ($NewAuthor -and $CanPublish) { $author = '' }
    $output = [IO.Path]::GetFullPath($OutputPath)
    foreach ($path in @($output, ($output + '.record.json'), ($output + '.user.json'))) {
        if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'Файл результата уже существует. Выберите новое имя: существующие ключи и регистрации не заменяются.' }
    }
    return [pscustomobject]@{
        IssuerPath = [IO.Path]::GetFullPath($IssuerPath); UserName = $user; AuthorId = $author
        CanPublish = $CanPublish; Admin = $Admin; Sections = $sections; ExpiresAt = $expiry; OutputPath = $output
        RegistryPath = [IO.Path]::GetFullPath($RegistryPath); Order = $Order; Receipt = $Receipt; NewAuthor = ($NewAuthor -and $CanPublish)
        ConsentPd = $ConsentPd; ConsentAds = $ConsentAds; ConsentVersion = $ConsentVersion; ConsentPolicy = $ConsentPolicy; ConsentAt = $consentTime
    }
}

function Write-IssuerProfile {
    param([string]$Path, $Request, [bool]$Replace = $false)
    $profile = [ordered]@{
        format = 'cthangover-keyissuer-user-v1'; user = $Request.UserName
        can_publish = $Request.CanPublish; is_admin = $Request.Admin; author_id = $Request.AuthorId
        sections = @($Request.Sections); expires_at = $Request.ExpiresAt
    }
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($profile | ConvertTo-Json -Depth 4))
    $mode = if ($Replace) { [IO.FileMode]::Create } else { [IO.FileMode]::CreateNew }
    $stream = New-Object IO.FileStream($Path, $mode, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}

function Invoke-IssuerIssue {
    param([string]$Executable, $Request)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Request.OutputPath))
    $profilePath = $Request.OutputPath + '.user.json'
    # Reserve the sidecar before invoking the CLI; never overwrite a profile.
    Write-IssuerProfile $profilePath $Request
    try {
        $arguments = @('issue', '--issuer', $Request.IssuerPath, '--user', $Request.UserName,
            '--sections', ($Request.Sections -join ','), '--out', $Request.OutputPath, '--registry', $Request.RegistryPath)
        if ($Request.NewAuthor) { $arguments += '--new-author' }
        elseif ($Request.CanPublish) { $arguments += @('--author-id', $Request.AuthorId) }
        if ($Request.Order -ne '') { $arguments += @('--order', $Request.Order) }
        if ($Request.Receipt -ne '') { $arguments += @('--receipt', $Request.Receipt) }
        if ($Request.Admin) { $arguments += '--admin' }
        if ($Request.ExpiresAt -ne '') { $arguments += @('--expires', $Request.ExpiresAt) }
        if ($Request.ConsentPd) { $arguments += @('--consent-pd', $Request.ConsentVersion) }
        if ($Request.ConsentAds) { $arguments += @('--consent-ads', $Request.ConsentVersion) }
        if ($Request.ConsentPd -or $Request.ConsentAds) {
            $arguments += @('--consent-policy', $Request.ConsentPolicy, '--consent-at', $Request.ConsentAt, '--consent-source', 'order')
        }
        $output = Invoke-IssuerProcess $Executable $arguments
        if ($Request.NewAuthor) {
            if ($output -match '(?m)^Author ID: (a-[a-f0-9]{8})\r?$') { $Request.AuthorId = $Matches[1] }
            else { throw 'Ключ выдан, но ID автора не прочитан. Восстановите данные через «Продлить по старому ключу».' }
            Write-IssuerProfile $profilePath $Request $true
        }
        $rename = ''
        if ($output -match '(?m)^Nickname changed: run on the server: (.+)\r?$') { $rename = $Matches[1].Trim() }
        return [pscustomobject]@{ TokenPath = $Request.OutputPath; RecordPath = $Request.OutputPath + '.record.json'; ProfilePath = $profilePath; AuthorId = $Request.AuthorId; RenameCommand = $rename }
    } catch {
        # Preserve recovery metadata if the child may already have written a key.
        if (-not [IO.File]::Exists($Request.OutputPath)) { [IO.File]::Delete($profilePath) }
        throw
    }
}

function Read-IssuerProfile {
    param([string]$Path)
    $info = New-Object IO.FileInfo($Path)
    if (-not $info.Exists -or $info.Length -gt 65536) { throw 'Файл данных пользователя отсутствует или превышает 64 КиБ.' }
    try {
        $profile = [IO.File]::ReadAllText($info.FullName) | ConvertFrom-Json
        if ($profile.format -cne 'cthangover-keyissuer-user-v1' -or $profile.can_publish -isnot [bool] -or $profile.sections -isnot [array]) { throw 'format' }
        if ($null -eq $profile.PSObject.Properties['is_admin']) { $profile | Add-Member -MemberType NoteProperty -Name is_admin -Value $false }
        if ($profile.is_admin -isnot [bool]) { throw 'admin type' }
        if ($profile.is_admin -and (-not $profile.can_publish -or $profile.sections.Count -ne 1 -or $profile.sections[0] -cne '*')) { throw 'admin scope' }
        Assert-IssuerText $profile.user 'Имя пользователя' 
        if ($profile.author_id -isnot [string] -or ($profile.can_publish -and $profile.author_id -cnotmatch '^[a-z0-9][a-z0-9_.-]{0,63}$')) { throw 'author_id' }
        foreach ($section in $profile.sections) { if ($section -isnot [string]) { throw 'section type' } }
        $sections = ConvertTo-IssuerSections ($profile.sections -join ',')
        if ($sections.Count -ne $profile.sections.Count -or $profile.expires_at -isnot [string]) { throw 'sections/expiry' }
        if ($profile.expires_at -ne '') { [void][DateTimeOffset]::ParseExact($profile.expires_at, 'yyyy-MM-ddTHH:mm:sszzz', [Globalization.CultureInfo]::InvariantCulture) }
        return $profile
    } catch { throw 'Это не файл данных пользователя генератора. Выберите сохранённый файл .token.user.json.' }
}

function Invoke-IssuerPurge {
    param([string]$Executable, [string]$Directory, [string]$ServerKeys, [string]$GraceDays, [bool]$DryRun, [string]$RegistryPath = '')
    if ([string]::IsNullOrWhiteSpace($Directory) -or -not [IO.Directory]::Exists($Directory)) { throw 'Выберите существующую папку с выданными ключами.' }
    if ([string]::IsNullOrWhiteSpace($ServerKeys) -or -not [IO.File]::Exists($ServerKeys)) { throw 'Выберите server.json той же пары master-ключей: по нему читается срок внутри каждого ключа.' }
    $days = 0
    if (-not [int]::TryParse($GraceDays.Trim(), [ref]$days) -or $days -lt 0 -or $days -gt 3650) { throw 'Срок хранения после окончания ключа: целое число дней от 0 до 3650.' }
    $arguments = @('purge-expired', '--dir', [IO.Path]::GetFullPath($Directory), '--keys', [IO.Path]::GetFullPath($ServerKeys), '--grace-days', [string]$days)
    if (-not [string]::IsNullOrWhiteSpace($RegistryPath)) { $arguments += @('--registry', [IO.Path]::GetFullPath($RegistryPath)) }
    if ($DryRun) { $arguments += '--dry-run' }
    # The CLI prints paths, nickname cleanup decisions and counts, never a bearer.
    return (Invoke-IssuerProcess $Executable $arguments)
}

function Invoke-IssuerInitialize {
    param([string]$Executable, [string]$Directory, [string]$Audience)
    Assert-IssuerText $Audience 'Идентификатор сервиса'
    if ([string]::IsNullOrWhiteSpace($Directory)) { throw 'Выберите новую папку для master-ключей.' }
    $path = [IO.Path]::GetFullPath($Directory)
    if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { throw 'Папка уже существует. Для новой пары выберите новое имя; прежние master-ключи не заменяются.' }
    [void](Invoke-IssuerProcess $Executable @('init', '--out', $path, '--audience', $Audience.Trim()))
    return [IO.Path]::Combine($path, 'issuer.json')
}

function Read-IssuerTokenRegistry {
    param([string]$Executable, [string]$RegistryPath, [string]$TokenPath)
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { throw 'Выберите реестр ключей.' }
    [object[]]$matchesByToken = ConvertFrom-Json -InputObject (Invoke-IssuerProcess $Executable @('lookup', '--registry', $RegistryPath, '--token', $TokenPath))
    if ($matchesByToken.Count -ne 1) { throw 'Старый ключ не найден в реестре.' }
    $entry = $matchesByToken[0]
    if ($entry.author_id -ne '') {
        [object[]]$history = ConvertFrom-Json -InputObject (Invoke-IssuerProcess $Executable @('lookup', '--registry', $RegistryPath, '--author-id', $entry.author_id))
        # Registry rows are append-only issue order; the last row is the most
        # recent grant even when two keys share the same issued_at second.
        $entry = $history[$history.Count - 1]
    }
    return [pscustomobject]@{
        format = 'cthangover-keyissuer-user-v1'; user = $entry.nick
        can_publish = ($entry.author_id -ne ''); is_admin = [bool]$entry.admin
        author_id = $entry.author_id; sections = @($entry.sections); expires_at = $entry.expires_at
        order = $entry.order; receipt = $entry.receipt
    }
}
