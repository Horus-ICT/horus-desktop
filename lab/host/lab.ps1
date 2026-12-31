# Runs on the real computer. Makes and controls the virtual machine "horus-lab". It never handles a sample.
param([Parameter(Mandatory)][ValidateSet('make', 'cut', 'picture', 'clean')][string]$Do)
$ErrorActionPreference = 'Stop'
$Vm = 'horus-lab'; $Snap = 'before-malware'; $Ready = 'samples-ready'   # Ready: unpacked and tested as files, none has been run
$vb = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
if (-not (Test-Path $vb)) { throw 'VirtualBox is not installed. Get it from virtualbox.org.' }
function VB { $ErrorActionPreference = 'Continue'; $o = & $vb @args 2>&1 | Out-String; if ($LASTEXITCODE) { throw "VirtualBox: $o" }; return $o }
function Get-State { if ((VB showvminfo $Vm --machinereadable) -match 'VMState="([^"]+)"') { return $Matches[1] } }
function Wait-Off { foreach ($i in 1..60) { if ((Get-State) -in 'poweroff', 'aborted', 'saved') { Start-Sleep 2; return }; Start-Sleep 1 }; throw 'The virtual machine did not stop.' }
$exists = (VB list vms) -match "`"$Vm`""
if ($Do -ne 'make' -and -not $exists) { throw "There is no virtual machine called $Vm yet. Run 1 first." }

switch ($Do) {
    'make' {
        if ($exists) { throw "$Vm is already there. Open it from VirtualBox." }
        $iso = Get-ChildItem (Join-Path $env:USERPROFILE 'Downloads') -Filter *.iso | Where-Object { $_.Length -gt 3GB } | Sort-Object LastWriteTime | Select-Object -Last 1
        if (-not $iso) { throw 'No Windows .iso file in Downloads. Download Windows 11 Enterprise (evaluation) first.' }
        $cs = Get-CimInstance Win32_ComputerSystem; $ram = [int]($cs.TotalPhysicalMemory / 1MB); $cores = [int]$cs.NumberOfLogicalProcessors
        $give = [Math]::Min(8192, [int]($ram / 2)); if ($give -lt 4096) { throw "This computer has $ram MB of memory; the lab needs 8 GB or more." }
        # the drive with the most room
        $drive = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Sort-Object FreeSpace | Select-Object -Last 1
        if ($drive.FreeSpace -lt 70GB) { throw "The emptiest drive ($($drive.DeviceID)) has $([int]($drive.FreeSpace / 1GB)) GB free; the lab needs 70 GB." }
        $base = "$($drive.DeviceID)\HorusLab"
        Write-Host "Windows file : $($iso.Name)`nMemory       : $give of $ram MB`nPlace        : $base"
        $null = VB createvm --name $Vm --ostype Windows11_64 --register --basefolder $base
        try {
            $null = VB modifyvm $Vm --memory $give --cpus ([Math]::Max(2, [Math]::Min(4, [int]($cores / 2)))) --firmware efi64 --tpm-type 2.0 --graphicscontroller vboxsvga --vram 128 --nic1 nat
            # nothing passes between the two machines: no clipboard, no dragging, no USB, no shared folder is ever added
            $null = VB modifyvm $Vm --clipboard-mode disabled --drag-and-drop disabled --usb-ohci off --usb-ehci off --usb-xhci off --nat-localhostreachable1 off
            $null = VB modifynvram $Vm inituefivarstore
            $null = VB modifynvram $Vm enrollmssignatures
            $null = VB modifynvram $Vm enrollorclpk
            $null = VB modifynvram $Vm secureboot --enable
            $disk = Join-Path $base "$Vm\$Vm.vdi"
            $null = VB createmedium disk --filename $disk --size 81920
            $null = VB storagectl $Vm --name SATA --add sata --controller IntelAhci --portcount 2
            $null = VB storageattach $Vm --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
            $null = VB storageattach $Vm --storagectl SATA --port 1 --device 0 --type dvddrive --medium $iso.FullName
        } catch { $why = $_; try { $null = VB unregistervm $Vm --delete } catch { }; throw $why }
        $null = VB startvm $Vm
        Write-Host "`nDone. Click inside the new window and press any key when it says 'Press any key to boot from CD'."
    }
    'cut' {
        if ((Get-State) -eq 'running') { Write-Host 'Shutting the virtual machine down...'; $null = VB controlvm $Vm acpipowerbutton; try { Wait-Off } catch { throw 'Shut Windows down inside the virtual machine, then run this again.' } }
        $info = VB showvminfo $Vm --machinereadable
        if ($info -match 'SharedFolderNameMachineMapping') { throw 'This machine has a shared folder. Remove it in VirtualBox, then run this again.' }
        $null = VB modifyvm $Vm --nic1 none --nic2 none --clipboard-mode disabled --drag-and-drop disabled
        $info = VB showvminfo $Vm --machinereadable
        if ($info -match '(?m)^nic\d="(?!none)') { throw 'The network is still connected. Do not go on.' }
        if ($info -match "SnapshotName[^=]*=`"$Snap`"") { throw "The snapshot '$Snap' is already there. Use 4 to go back to it." }
        $null = VB snapshot $Vm take $Snap
        $null = VB startvm $Vm
        Write-Host "`nThe virtual machine has no network card now, and a clean copy of it is kept. Go on with 3-test-files inside it."
    }
    'picture' {
        $dir = Join-Path $PSScriptRoot 'results'; New-Item -ItemType Directory -Force $dir | Out-Null
        $f = Join-Path $dir ('result-{0:yyyyMMdd-HHmmss}.png' -f (Get-Date))
        $null = VB controlvm $Vm screenshotpng $f
        Write-Host "Saved: $f"
        if ((VB showvminfo $Vm --machinereadable) -notmatch "SnapshotName[^=]*=`"$Ready`"") {   # the first picture is the one after step 3
            Write-Host 'Keeping a copy of the machine at this point...'; $null = VB snapshot $Vm take $Ready
        }
    }
    'clean' {
        if ((Get-State) -eq 'running') { $null = VB controlvm $Vm poweroff; Wait-Off }
        $to = if ((VB showvminfo $Vm --machinereadable) -match "SnapshotName[^=]*=`"$Ready`"") { $Ready } else { $Snap }
        $null = VB snapshot $Vm restore $to
        if ((VB showvminfo $Vm --machinereadable) -match '(?m)^nic\d="(?!none)') { throw 'The network is connected. Do not go on.' }
        $null = VB startvm $Vm
        Write-Host 'Back to the clean copy, still without a network.'
    }
}
