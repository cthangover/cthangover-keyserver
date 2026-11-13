param([switch]$NoShow)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms
. (Join-Path $PSScriptRoot 'keyissuer_gui_core.ps1')

$script:issuerProject = Split-Path $PSScriptRoot -Parent
$script:issuerExecutable = Join-Path $script:issuerProject 'bin/keyissuer.exe'
$script:issuedTokenPath = $null
$script:issuerBusy = $false
$script:sectionsBeforeAdmin = ''
$script:newIssuerAuthor = $true
$script:autoRegistryPath = ''
$script:renameAuthorCommand = ''
# Deleting user data asks first; tests replace this with a scripted answer.
$script:issuerConfirmPurge = {
    param([string]$Preview)
    $answer = [Windows.MessageBox]::Show($script:issuerWindow,
        "Удалить перечисленные данные ключей и согласий без возможности восстановления?`n`n" + $Preview,
        'Удаление данных истёкших ключей', [Windows.MessageBoxButton]::YesNo, [Windows.MessageBoxImage]::Warning)
    return $answer -eq [Windows.MessageBoxResult]::Yes
}
[xml]$layout = [IO.File]::ReadAllText((Join-Path $script:issuerProject 'ui/keyissuer.xaml'))
$reader = New-Object Xml.XmlNodeReader($layout)
try { $script:issuerWindow = [Windows.Markup.XamlReader]::Load($reader) }
finally { $reader.Close() }
$script:issuerControls = @{}
foreach ($name in @('Tabs','LoadProfile','RenewToken','NewUser','BrowseIssuer','IssuerPath','RegistryPath','BrowseRegistry','Order','Receipt','RenameHint','CopyRename','UserName','CanPublish','IsAdmin',
    'ConsentPd','ConsentAds','ConsentVersion','ConsentPolicy','ConsentAt','NewAuthorId','AuthorId','Sections','Permanent','ExpiryDate','BrowseOutput','OutputPath','Issue',
    'Audience','MasterDirectory','BrowseMaster','Initialize','Status','CopyToken','OpenFolder',
    'PurgeDirectory','BrowsePurgeDirectory','PurgeKeys','BrowsePurgeKeys','PurgeGraceDays','PurgePreview','PurgeRun','PurgeOutput')) {
    $script:issuerControls[$name] = $script:issuerWindow.FindName($name)
    if ($null -eq $script:issuerControls[$name]) { throw "Missing UI element: $name" }
}

function Set-IssuerStatus {
    param([string]$Text, [bool]$ErrorState = $false)
    $script:issuerControls.Status.Text = $Text
    $script:issuerControls.Status.Foreground = if ($ErrorState) { [Windows.Media.Brushes]::Firebrick } else { [Windows.Media.Brushes]::DarkSlateBlue }
}

function Set-IssuerBusy {
    param([bool]$Busy)
    $script:issuerBusy = $Busy
    $script:issuerControls.Tabs.IsEnabled = -not $Busy
    $script:issuerWindow.Cursor = if ($Busy) { [Windows.Input.Cursors]::Wait } else { [Windows.Input.Cursors]::Arrow }
    # Paint progress before the short offline child process starts.
    $script:issuerWindow.Dispatcher.Invoke([action]{}, [Windows.Threading.DispatcherPriority]::Render)
}

function Reset-IssuerResult {
    $script:issuedTokenPath = $null
    $script:renameAuthorCommand = ''
    $script:issuerControls.RenameHint.Text = ''
    $script:issuerControls.CopyRename.IsEnabled = $false
    $script:issuerControls.CopyToken.IsEnabled = $false
    $script:issuerControls.OpenFolder.IsEnabled = $false
}

function Reset-IssuerConsents {
    $script:issuerControls.ConsentPd.IsChecked = $false
    $script:issuerControls.ConsentAds.IsChecked = $false
    $script:issuerControls.ConsentAt.Text = ''
}

function Set-NewIssuerOutput {
    $filename = 'user-' + [datetime]::Now.ToString('yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.token'
    $script:issuerControls.OutputPath.Text = Join-Path (Join-Path $script:issuerProject 'private') $filename
}

function Update-IssuerAuthorAccess {
    $enabled = $script:issuerControls.CanPublish.IsChecked -eq $true
    $script:issuerControls.AuthorId.IsEnabled = $enabled
    $script:issuerControls.NewAuthorId.IsEnabled = $enabled
    # A blank author ID is generated and reserved by the CLI, never by WPF.
}

function Invoke-IssuerUiIssue {
    if ($script:issuerBusy) { return }
    Reset-IssuerResult
    try {
        $parameters = @{
            IssuerPath = $script:issuerControls.IssuerPath.Text
            RegistryPath = $script:issuerControls.RegistryPath.Text
            Order = $script:issuerControls.Order.Text
            Receipt = $script:issuerControls.Receipt.Text
            ConsentPd = $script:issuerControls.ConsentPd.IsChecked -eq $true
            ConsentAds = $script:issuerControls.ConsentAds.IsChecked -eq $true
            ConsentVersion = $script:issuerControls.ConsentVersion.Text
            ConsentPolicy = $script:issuerControls.ConsentPolicy.Text
            ConsentAt = $script:issuerControls.ConsentAt.Text
            NewAuthor = ($script:newIssuerAuthor -and [string]::IsNullOrWhiteSpace($script:issuerControls.AuthorId.Text))
            UserName = $script:issuerControls.UserName.Text
            Admin = $script:issuerControls.IsAdmin.IsChecked -eq $true
            CanPublish = $script:issuerControls.CanPublish.IsChecked -eq $true
            AuthorId = $script:issuerControls.AuthorId.Text
            SectionsText = $script:issuerControls.Sections.Text
            Permanent = $script:issuerControls.Permanent.IsChecked -eq $true
            ExpiryDate = $script:issuerControls.ExpiryDate.SelectedDate
            OutputPath = $script:issuerControls.OutputPath.Text
        }
        $request = Get-IssuerRequest @parameters
        Set-IssuerStatus 'Выпускается пользовательский ключ…'
        Set-IssuerBusy $true
        $result = Invoke-IssuerIssue $script:issuerExecutable $request
        Reset-IssuerConsents
        $script:issuedTokenPath = $result.TokenPath
        $script:issuerControls.AuthorId.Text = $result.AuthorId
        $script:newIssuerAuthor = $false
        if ($result.RenameCommand -ne '') {
            $script:renameAuthorCommand = $result.RenameCommand
            $script:issuerControls.RenameHint.Text = "Ник изменён. Выполните на сервере (при необходимости добавьте --db и --storage-root):`n" + $result.RenameCommand
            $script:issuerControls.CopyRename.IsEnabled = $true
        }
        $script:issuerControls.CopyToken.IsEnabled = $true
        $script:issuerControls.OpenFolder.IsEnabled = $true
        $access = if ($request.CanPublish) {
            "Публикация разрешена в разделах: " + ($request.Sections -join ', ') + ". ID автора: " + $result.AuthorId
        } else {
            'Только чтение и скачивание. Для публикации выберите «Новый пользователь» и выпустите новый ключ с отметкой «Разрешить загружать новые моды и обновлять свои» и разрешённым разделом; импортируйте новую .record.json на сервер.'
        }
        Set-IssuerStatus ("Ключ выдан: {0}`n{1}`nПользователю — .token; администратору для импорта — .record.json. Для перевыпуска откройте .user.json." -f $result.TokenPath, $access)
    } catch { Set-IssuerStatus $_.Exception.Message $true }
    finally { Set-IssuerBusy $false }
}

function Open-IssuerProfile {
    param([string]$Path)
    # Validate everything before changing the visible form.
    $profile = Read-IssuerProfile $Path
    Set-IssuerProfileForm $profile
}

function Set-IssuerProfileForm {
    param($profile)
    $script:newIssuerAuthor = $false
    $expiry = $null
    if ($profile.expires_at -ne '') { $expiry = [DateTimeOffset]::Parse($profile.expires_at).LocalDateTime.Date }
    Reset-IssuerResult
    $script:issuerControls.IsAdmin.IsChecked = $false
    $script:issuerControls.UserName.Text = $profile.user
    Reset-IssuerConsents
    $script:issuerControls.Order.Text = ''
    $script:issuerControls.Receipt.Text = ''
    $script:issuerControls.AuthorId.Text = $profile.author_id
    $script:issuerControls.CanPublish.IsChecked = $profile.can_publish
    $script:issuerControls.Sections.Text = $profile.sections -join ', '
    $script:issuerControls.Permanent.IsChecked = $profile.expires_at -eq ''
    $script:issuerControls.ExpiryDate.SelectedDate = $expiry
    # After the expiry: the administrator role turns a permanent profile into a dated one.
    $script:issuerControls.IsAdmin.IsChecked = $profile.is_admin
    Update-IssuerAuthorAccess
    Set-NewIssuerOutput
    Set-IssuerStatus 'Данные пользователя загружены. ID автора сохранён; выберите новый срок и файл для перевыпуска.'
}

$script:issuerControls.IsAdmin.Add_Checked({
    $script:sectionsBeforeAdmin = $script:issuerControls.Sections.Text
    $script:issuerControls.CanPublish.IsChecked = $true
    $script:issuerControls.CanPublish.IsEnabled = $false
    $script:issuerControls.Sections.Text = '*'
    $script:issuerControls.Sections.IsEnabled = $false
    $script:issuerControls.Permanent.IsChecked = $false
    $script:issuerControls.Permanent.IsEnabled = $false
    if ($null -eq $script:issuerControls.ExpiryDate.SelectedDate) { $script:issuerControls.ExpiryDate.SelectedDate = [datetime]::Today.AddYears(1) }
    Set-IssuerStatus 'Будет выдан ключ администратора: все разделы, создание разделов и обновление любых модов. Он всегда с датой окончания.'
})
$script:issuerControls.IsAdmin.Add_Unchecked({
    $script:issuerControls.Permanent.IsEnabled = $true
    $script:issuerControls.CanPublish.IsEnabled = $true
    $script:issuerControls.Sections.IsEnabled = $true
    $script:issuerControls.Sections.Text = $script:sectionsBeforeAdmin
})
$script:issuerControls.CanPublish.Add_Checked({ Update-IssuerAuthorAccess })
$script:issuerControls.CanPublish.Add_Unchecked({ Update-IssuerAuthorAccess })
$script:issuerControls.Permanent.Add_Checked({ $script:issuerControls.ExpiryDate.IsEnabled = $false })
$script:issuerControls.Permanent.Add_Unchecked({ $script:issuerControls.ExpiryDate.IsEnabled = $true })
$script:issuerControls.NewAuthorId.Add_Click({
    $script:newIssuerAuthor = $true
    $script:issuerControls.AuthorId.Text = ''
    Set-IssuerStatus 'Новый ID автора будет создан при выпуске ключа. Для продления откройте прежний ключ или данные пользователя.'
})
$script:issuerControls.NewUser.Add_Click({
    Reset-IssuerResult
    $script:issuerControls.IsAdmin.IsChecked = $false
    $script:newIssuerAuthor = $true
    Reset-IssuerConsents
    $script:issuerControls.Order.Text = ''
    $script:issuerControls.Receipt.Text = ''
    $script:issuerControls.UserName.Text = ''
    $script:issuerControls.CanPublish.IsChecked = $false
    $script:issuerControls.AuthorId.Text = ''
    $script:issuerControls.Sections.Text = ''
    $script:issuerControls.Permanent.IsChecked = $true
    $script:issuerControls.ExpiryDate.SelectedDate = [datetime]::Today.AddYears(1)
    Set-NewIssuerOutput
    Set-IssuerStatus 'Укажите имя, права и разрешённые разделы нового пользователя.'
})
$script:issuerControls.BrowseIssuer.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Выберите issuer.json офлайн-генератора'
    $dialog.Filter = 'Конфигурация генератора (issuer.json)|issuer.json|JSON (*.json)|*.json'
    if ($dialog.ShowDialog($script:issuerWindow)) { $script:issuerControls.IssuerPath.Text = $dialog.FileName }
})
$script:issuerControls.BrowseRegistry.Add_Click({
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Title = 'Реестр ключей (существующий или новый)'
    $dialog.Filter = 'Реестр JSON (*.json)|*.json'
    $dialog.FileName = 'registry.json'
    $dialog.OverwritePrompt = $false
    if ($dialog.ShowDialog($script:issuerWindow)) { $script:issuerControls.RegistryPath.Text = $dialog.FileName }
})
$script:issuerControls.IssuerPath.Add_TextChanged({
    try {
        $next = Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($script:issuerControls.IssuerPath.Text))) 'registry.json'
        if ([string]::IsNullOrWhiteSpace($script:issuerControls.RegistryPath.Text) -or $script:issuerControls.RegistryPath.Text -eq $script:autoRegistryPath) {
            $script:issuerControls.RegistryPath.Text = $next
        }
        $script:autoRegistryPath = $next
    } catch { }
})
function Open-IssuerToken {
    param([string]$Path)
    $profile = Read-IssuerTokenRegistry $script:issuerExecutable $script:issuerControls.RegistryPath.Text $Path
    Set-IssuerProfileForm $profile
    $script:issuerControls.Order.Text = $profile.order
    $script:issuerControls.Receipt.Text = $profile.receipt
    Set-IssuerStatus 'Данные восстановлены из реестра по старому ключу. ID автора сохранён; выберите новый срок. Если ник уже очищен, укажите новый.'
}
$script:issuerChooseOldToken = {
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Старый ключ подписчика'
    $dialog.Filter = 'Ключ (*.token)|*.token'
    if ($dialog.ShowDialog($script:issuerWindow)) { return $dialog.FileName }
    return ''
}
$script:issuerControls.RenewToken.Add_Click({
    $path = & $script:issuerChooseOldToken
    if (-not [string]::IsNullOrWhiteSpace($path)) {
        try { Set-IssuerBusy $true; Open-IssuerToken $path }
        catch { Set-IssuerStatus $_.Exception.Message $true }
        finally { Set-IssuerBusy $false }
    }
})
$script:issuerControls.CopyRename.Add_Click({
    if ($script:renameAuthorCommand -ne '') { [Windows.Clipboard]::SetText($script:renameAuthorCommand) }
})
$script:issuerControls.BrowseOutput.Add_Click({
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Title = 'Новый файл пользовательского ключа'
    $dialog.Filter = 'Ключ (*.token)|*.token'
    $dialog.DefaultExt = '.token'
    $dialog.FileName = [IO.Path]::GetFileName($script:issuerControls.OutputPath.Text)
    $dialog.OverwritePrompt = $false
    if ($dialog.ShowDialog($script:issuerWindow)) { $script:issuerControls.OutputPath.Text = $dialog.FileName }
})
$script:issuerControls.LoadProfile.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Данные пользователя для перевыпуска ключа'
    $dialog.Filter = 'Данные пользователя (*.user.json)|*.user.json'
    if ($dialog.ShowDialog($script:issuerWindow)) {
        try { Open-IssuerProfile $dialog.FileName }
        catch { Set-IssuerStatus $_.Exception.Message $true }
    }
})
$script:issuerControls.BrowseMaster.Add_Click({
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.Title = 'Имя новой папки для master-ключей'
    $dialog.FileName = 'keys-' + [datetime]::Now.ToString('yyyyMMdd-HHmmss')
    $dialog.OverwritePrompt = $false
    $dialog.CheckPathExists = $true
    if ($dialog.ShowDialog($script:issuerWindow)) { $script:issuerControls.MasterDirectory.Text = $dialog.FileName }
})
$script:issuerControls.Initialize.Add_Click({
    if ($script:issuerBusy) { return }
    try {
        Reset-IssuerResult
        Set-IssuerStatus 'Создаётся новая пара master-ключей…'
        Set-IssuerBusy $true
        $path = Invoke-IssuerInitialize $script:issuerExecutable $script:issuerControls.MasterDirectory.Text $script:issuerControls.Audience.Text
        $script:issuerControls.IssuerPath.Text = $path
        $script:issuerControls.Tabs.SelectedIndex = 0
        Set-IssuerStatus 'Новая пара создана. issuer.json выбран для выпуска. Передайте server.json администратору сервера.'
    } catch { Set-IssuerStatus $_.Exception.Message $true }
    finally { Set-IssuerBusy $false }
})
$script:issuerControls.Issue.Add_Click({ Invoke-IssuerUiIssue })

function Invoke-IssuerUiPurge {
    param([bool]$Delete)
    if ($script:issuerBusy) { return }
    $controls = $script:issuerControls
    try {
        Set-IssuerStatus 'Проверяются сроки хранения данных ключей и согласий…'
        Set-IssuerBusy $true
        $preview = Invoke-IssuerPurge $script:issuerExecutable $controls.PurgeDirectory.Text $controls.PurgeKeys.Text $controls.PurgeGraceDays.Text $true $controls.RegistryPath.Text
        $controls.PurgeOutput.Text = $preview.Trim()
        if (-not $Delete) {
            Set-IssuerStatus 'Проверка завершена: ниже данные ключей и число согласий к удалению. Файлы не изменены.'
            return
        }
        if ($preview -notmatch '(?m)^would delete(?: nickname)?: |^would delete consents: [1-9][0-9]*\r?$') {
            Set-IssuerStatus 'Удалять нечего: срок хранения данных ключей и согласий ещё не истёк.'
            return
        }
        Set-IssuerBusy $false
        if (-not (& $script:issuerConfirmPurge $preview.Trim())) {
            Set-IssuerStatus 'Удаление отменено. Файлы не изменены.'
            return
        }
        Set-IssuerBusy $true
        $result = Invoke-IssuerPurge $script:issuerExecutable $controls.PurgeDirectory.Text $controls.PurgeKeys.Text $controls.PurgeGraceDays.Text $false $controls.RegistryPath.Text
        $controls.PurgeOutput.Text = $result.Trim()
        Set-IssuerStatus 'Данные ключей и согласий с истёкшим сроком хранения удалены. Итог — ниже.'
    } catch { Set-IssuerStatus $_.Exception.Message $true }
    finally { Set-IssuerBusy $false }
}

$script:issuerControls.PurgePreview.Add_Click({ Invoke-IssuerUiPurge $false })
$script:issuerControls.PurgeRun.Add_Click({ Invoke-IssuerUiPurge $true })
$script:issuerControls.BrowsePurgeDirectory.Add_Click({
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = 'Папка с выданными ключами (.token, .record.json, .user.json)'
    $dialog.SelectedPath = $script:issuerControls.PurgeDirectory.Text
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $script:issuerControls.PurgeDirectory.Text = $dialog.SelectedPath }
    $dialog.Dispose()
})
$script:issuerControls.BrowsePurgeKeys.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Выберите server.json той же пары master-ключей'
    $dialog.Filter = 'Ключи сервера (server.json)|server.json|JSON (*.json)|*.json'
    if ($dialog.ShowDialog($script:issuerWindow)) { $script:issuerControls.PurgeKeys.Text = $dialog.FileName }
})
$script:issuerControls.Tabs.Add_SelectionChanged({ $script:issuerControls.Issue.IsEnabled = $script:issuerControls.Tabs.SelectedIndex -eq 0 })
$script:issuerControls.CopyToken.Add_Click({
    try {
        if ($null -eq $script:issuedTokenPath) { return }
        $info = New-Object IO.FileInfo($script:issuedTokenPath)
        if ($info.Length -gt 2048) { throw 'Неверный размер файла ключа.' }
        $token = [IO.File]::ReadAllText($script:issuedTokenPath).Trim()
        if ($token -cnotmatch '^[A-Za-z0-9_-]{1024}$') { throw 'Неверный формат файла ключа.' }
        [Windows.Clipboard]::SetText($token)
        Set-IssuerStatus 'Выданный ключ скопирован в буфер обмена.'
        $token = $null
    } catch { Set-IssuerStatus $_.Exception.Message $true }
})
$script:issuerControls.OpenFolder.Add_Click({
    if ($null -ne $script:issuedTokenPath) {
        try { Start-Process -FilePath ([IO.Path]::GetDirectoryName($script:issuedTokenPath)) | Out-Null }
        catch { Set-IssuerStatus $_.Exception.Message $true }
    }
})
$script:issuerWindow.Add_Closing({ param($sender, $eventArgs) if ($script:issuerBusy) { $eventArgs.Cancel = $true } })
$script:issuerControls.IssuerPath.Text = Join-Path $script:issuerProject 'keys/issuer.json'
$script:issuerControls.MasterDirectory.Text = Join-Path $script:issuerProject 'keys'
$script:issuerControls.PurgeDirectory.Text = Join-Path $script:issuerProject 'private'
$script:issuerControls.PurgeKeys.Text = Join-Path $script:issuerProject 'keys/server.json'
$script:issuerControls.ExpiryDate.SelectedDate = [datetime]::Today.AddYears(1)
Set-NewIssuerOutput
if (-not $NoShow) { [void]$script:issuerWindow.ShowDialog() }
