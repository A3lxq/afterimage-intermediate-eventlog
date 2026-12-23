#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

SRC_QCOW2="dist/afterimage-intermediate-eventlog-ctf.qcow2"
OUT_DIR="dist"
VM_NAME="afterimage-intermediate-eventlog-ctf"
VMDK="$OUT_DIR/$VM_NAME-disk001.vmdk"
OVF="$OUT_DIR/$VM_NAME.ovf"
MF="$OUT_DIR/$VM_NAME.mf"
OVA="$OUT_DIR/$VM_NAME.ova"
MEM_MB=1536
CPUS=2

if [ ! -f "$SRC_QCOW2" ]; then
  echo "Missing $SRC_QCOW2. Run ./scripts/export-vm.sh first." >&2
  exit 1
fi

echo "== Converting qcow2 -> stream-optimized VMDK =="
rm -f "$VMDK"
qemu-img convert -p -O vmdk -o subformat=streamOptimized "$SRC_QCOW2" "$VMDK"

VMDK_SIZE=$(stat -c %s "$VMDK")
CAPACITY_BYTES=$(qemu-img info --output=json "$SRC_QCOW2" | python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])')
POPULATED_SIZE="$VMDK_SIZE"

cat > "$OVF" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<Envelope vmw:buildId="build-$VM_NAME" xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:cim="http://schemas.dmtf.org/wbem/wscim/1/common" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" xmlns:vmw="http://www.vmware.com/schema/ovf" xmlns:vssd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <References>
    <File ovf:href="$(basename "$VMDK")" ovf:id="file1" ovf:size="$VMDK_SIZE"/>
  </References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="$CAPACITY_BYTES" ovf:capacityAllocationUnits="byte" ovf:diskId="vmdisk1" ovf:fileRef="file1" ovf:format="http://www.vmware.com/interfaces/specifications/vmdk.html#streamOptimized" ovf:populatedSize="$POPULATED_SIZE"/>
  </DiskSection>
  <NetworkSection>
    <Info>The list of logical networks</Info>
    <Network ovf:name="NAT">
      <Description>Host-only / NAT network for the isolated CTF lab.</Description>
    </Network>
  </NetworkSection>
  <VirtualSystem ovf:id="$VM_NAME">
    <Info>Afterimage CTF VM (Ubuntu Server 24.04 LTS, native build)</Info>
    <Name>$VM_NAME</Name>
    <OperatingSystemSection ovf:id="101" ovf:version="24.04" vmw:osType="ubuntu64Guest">
      <Info>The kind of installed guest operating system</Info>
      <Description>Ubuntu Linux (64-bit)</Description>
    </OperatingSystemSection>
    <VirtualHardwareSection>
      <Info>Virtual hardware requirements</Info>
      <System>
        <vssd:ElementName>Virtual Hardware Family</vssd:ElementName>
        <vssd:InstanceID>0</vssd:InstanceID>
        <vssd:VirtualSystemIdentifier>$VM_NAME</vssd:VirtualSystemIdentifier>
        <vssd:VirtualSystemType>vmx-19</vssd:VirtualSystemType>
      </System>
      <Item>
        <rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits>
        <rasd:Description>Number of virtual CPUs</rasd:Description>
        <rasd:ElementName>$CPUS virtual CPU(s)</rasd:ElementName>
        <rasd:InstanceID>1</rasd:InstanceID>
        <rasd:ResourceType>3</rasd:ResourceType>
        <rasd:VirtualQuantity>$CPUS</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits>
        <rasd:Description>Memory Size</rasd:Description>
        <rasd:ElementName>${MEM_MB}MB of memory</rasd:ElementName>
        <rasd:InstanceID>2</rasd:InstanceID>
        <rasd:ResourceType>4</rasd:ResourceType>
        <rasd:VirtualQuantity>$MEM_MB</rasd:VirtualQuantity>
      </Item>
      <Item>
        <rasd:Address>0</rasd:Address>
        <rasd:Description>IDE Controller</rasd:Description>
        <rasd:ElementName>IDE Controller 0</rasd:ElementName>
        <rasd:InstanceID>3</rasd:InstanceID>
        <rasd:ResourceSubType>PIIX4</rasd:ResourceSubType>
        <rasd:ResourceType>5</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>0</rasd:AddressOnParent>
        <rasd:ElementName>Hard Disk 1</rasd:ElementName>
        <rasd:HostResource>ovf:/disk/vmdisk1</rasd:HostResource>
        <rasd:InstanceID>4</rasd:InstanceID>
        <rasd:Parent>3</rasd:Parent>
        <rasd:ResourceType>17</rasd:ResourceType>
      </Item>
      <Item>
        <rasd:AddressOnParent>7</rasd:AddressOnParent>
        <rasd:AutomaticAllocation>true</rasd:AutomaticAllocation>
        <rasd:Connection>NAT</rasd:Connection>
        <rasd:Description>E1000 ethernet adapter -- host-only NAT</rasd:Description>
        <rasd:ElementName>Network adapter 1</rasd:ElementName>
        <rasd:InstanceID>5</rasd:InstanceID>
        <rasd:ResourceSubType>E1000</rasd:ResourceSubType>
        <rasd:ResourceType>10</rasd:ResourceType>
      </Item>
    </VirtualHardwareSection>
    <AnnotationSection>
      <Info>A description of the meaning of the VM</Info>
      <Annotation>Afterimage -- afterimage-intermediate-eventlog. Forensics-only box -- there is
no live service to attack, only static artifacts served over plain
HTTP for download/analysis. Flags are STATIC, baked in at build time
from a fixed release secret.</Annotation>
    </AnnotationSection>
  </VirtualSystem>
</Envelope>
EOF

python3 -c "import xml.etree.ElementTree as ET; ET.parse('$OVF')" && echo "XML OK"

OVF_HASH=$(sha256sum "$OVF" | cut -d' ' -f1)
VMDK_HASH=$(sha256sum "$VMDK" | cut -d' ' -f1)
cat > "$MF" <<EOF
SHA256($(basename "$OVF"))= $OVF_HASH
SHA256($(basename "$VMDK"))= $VMDK_HASH
EOF

rm -f "$OVA"
tar -C "$OUT_DIR" -cf "$OVA" "$(basename "$OVF")" "$(basename "$MF")" "$(basename "$VMDK")"

tar -tvf "$OVA"
( cd "$OUT_DIR" && sha256sum -c "$(basename "$MF")" )

echo "Built: $OVA ($(du -h "$OVA" | cut -f1))"

if command -v VBoxManage >/dev/null 2>&1; then
  VBoxManage import "$OVA" --dry-run
  echo "VBoxManage accepted the appliance (dry-run)."
else
  echo "VBoxManage not found -- structural validation only."
fi

rm -f "$VMDK" "$OVF" "$MF"
echo "Cleaned up intermediate files."
