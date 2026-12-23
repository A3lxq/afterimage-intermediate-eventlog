# VM / OVA -- afterimage-intermediate-eventlog

Guest OS: **Ubuntu Server 24.04 LTS** (official cloud image), via
QEMU/KVM + cloud-init (NoCloud). Native build -- no Docker. This box
has **no live target**: `remote-provision.sh` runs the exact same
generator this box's Docker build uses to produce `security.evtx`,
then serves it as a plain static file over nginx. There is nothing to
attack, scan, or exploit on this VM -- every flag comes from analysing
that artifact.

Flags are **static**, baked in once at provisioning time from a fixed
release secret (not a per-deployment secret like the Docker build
uses) -- every copy of the exported OVA has the same flags. The
release secret itself is never committed; `organizer/release-secret.txt`
(gitignored) holds it, and `organizer/verify.py` uses it to check
submissions.

## Layout

```
vm/
    images/            base cloud image (symlinked to the shared cache, gitignored)
    cloud-init/        user-data.yaml, meta-data.yaml, network-config.yaml (committed)
    seed/              generated cloud-init seed.img (gitignored)
    disks/             the VM's writable qcow2 disk (gitignored, large)
    keys/              build-only SSH keypair (gitignored)
    scripts/
        box.sh                full build in one command
        create-disk.sh         build the disk + seed from the base image
        boot-vm.sh             start the VM (host-only networking)
        stop-vm.sh             clean shutdown
        provision.sh           (host) deploy the challenge via SSH
        remote-provision.sh    (runs inside the VM) generates the
                               artifact(s) and wires up nginx -- a
                               direct native translation of
                               docker/entrypoint.sh
        verify_artifacts.py    shared forensic-extraction core (same
                               file used standalone in Docker-build
                               testing) -- never trusts the
                               generator's own output blindly
        verify.sh               downloads the served artifact(s), runs
                               verify_artifacts.py against them on the
                               guest, and checks every result against
                               the HMAC-derived expected flag
        export-vm.sh            snapshot + flatten to a standalone qcow2
        export-ova.sh            package that into a standard OVA
```

## Build from source

```
cd vm
# put ubuntu-24.04-server-cloudimg-amd64.img in images/ first
# put your own ed25519 keypair in keys/ctfbuilder_ed25519[.pub],
# and reference the .pub in cloud-init/user-data.yaml
# generate a release secret: openssl rand -hex 32 > ../organizer/release-secret.txt
./scripts/box.sh
```

Before committing or uploading, run `../scripts/check-flag-leak.sh`
from the repo root to confirm no real flag value ever landed in the
tracked source tree.
