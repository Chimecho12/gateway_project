# Static checks on the host PC after create-vms.ps1 (ASCII only).
$vbm = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
foreach ($n in "n2sf-gw", "n2sf-term1", "n2sf-term2", "n2sf-relay", "n2sf-node") {
  "== $n"
  & $vbm showvminfo $n --machinereadable | Select-String '^(memory|cpus|nic[1-4]|intnet[2-3]|hostonlyadapter4|nicpromisc[2-4]|macaddress[2-4]|Forwarding)'
}
# fix 2: gw under Hyper-V NEM must stay at 1 CPU. This line in VBox.log means NEM is in use.
$log = Join-Path $env:USERPROFILE "VirtualBox VMs\n2sf-gw\Logs\VBox.log"
if (Test-Path $log) { Select-String -Path $log -Pattern 'fall back to NEM' | Select-Object -First 1 }
# fix 5: every Forwarding line must start with ssh,tcp,127.0.0.1
