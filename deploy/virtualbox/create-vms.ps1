# N2SF multi-VM lab: clone 5 VMs from the verified single-VM snapshot and wire 3 internal networks + 1 host-only (mgmt).
# Run in PowerShell on the host PC with the source VM (n2sf_lab) powered off.
# ASCII only on purpose (Windows PowerShell 5.1 reads BOM-less files as ANSI). See README.md for the Korean notes.
#   fix 2: gw gets 1 CPU (2 CPUs under Hyper-V NEM caused soft lockups)
#   fix 4: "--nat-pf1 delete ssh" (VirtualBox 7.2.20 rejects "--natpf1=delete=ssh")
#   fix 5: SSH port forward bound to 127.0.0.1 (empty host IP lets other machines on the LAN reach SSH)
param(
  [string]$Source = "n2sf_lab",
  [string]$Snapshot = "single-vm-verified",
  [string]$HostOnly = "",            # e.g. "VirtualBox Host-Only Ethernet Adapter #2"; empty = create one
  [switch]$SkipClone
)
$ErrorActionPreference = "Stop"
$vbm = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# Memory start values (NFR-ENV-08, 16GB host profile, total 10240MB): gw 5120, term1 1536, term2 768, relay 768, node 2048.
# Measure after the first boot and adjust. node needs 3072MB for Gemma 3 (n2sf.ps1 vm-prepare sets it from the config model).
$vms = [ordered]@{
  "n2sf-gw"    = @{ mem = 5120; cpus = 1; ssh = 2231; nics = @(@{ n = 2; net = "n2sf-pub" }, @{ n = 3; net = "n2sf-ext" }) }
  "n2sf-term1" = @{ mem = 1536; cpus = 1; ssh = 2232; nics = @(@{ n = 2; net = "n2sf-pub" }) }
  "n2sf-term2" = @{ mem = 768;  cpus = 1; ssh = 2233; nics = @(@{ n = 2; net = "n2sf-pub" }) }
  "n2sf-relay" = @{ mem = 768;  cpus = 1; ssh = 2234; nics = @(@{ n = 2; net = "n2sf-ext" }, @{ n = 3; net = "n2sf-cloud" }) }
  "n2sf-node"  = @{ mem = 2048; cpus = 1; ssh = 2235; nics = @(@{ n = 2; net = "n2sf-cloud" }) }
}

if (-not $SkipClone) {
  foreach ($name in $vms.Keys) {
    & $vbm clonevm $Source --snapshot=$Snapshot --options=link --name=$name --register
  }
}

foreach ($name in $vms.Keys) {
  $v = $vms[$name]
  & $vbm modifyvm $name --memory=$($v.mem) --cpus=$($v.cpus)
  foreach ($nic in $v.nics) {
    $i = $nic.n
    & $vbm modifyvm $name "--nic$i=intnet" "--intnet$i=$($nic.net)" "--nic-promisc$i=allow-all"
  }
  & $vbm modifyvm $name --nat-pf1 delete ssh 2>$null
  & $vbm modifyvm $name --nat-pf1 "ssh,tcp,127.0.0.1,$($v.ssh),,22"
}

# Management network (n2sf-mgmt): host-only adapter, PC = 192.168.60.1, control = 192.168.60.10 (macvlan on gw enp0s10).
if ($HostOnly -eq "") {
  & $vbm hostonlyif create
  $HostOnly = (& $vbm list hostonlyifs | Select-String '^Name:' | Select-Object -Last 1).ToString().Split(":", 2)[1].Trim()
}
& $vbm hostonlyif ipconfig $HostOnly --ip=192.168.60.1 --netmask=255.255.255.0
& $vbm modifyvm n2sf-gw --nic4=hostonly "--host-only-adapter4=$HostOnly" --nic-promisc4=allow-all
Write-Output "host-only adapter: $HostOnly"
& $vbm list vms
