# CVE-2022-2590 — Dirty COW Restricted to Shared Memory (shmem/tmpfs)

CMPE 410 – Network Security and Encryption · Course Project
Author: DAHLIA MOHAMMADI (Student ID: 10915528) 

A hands-on analysis and proof-of-concept reproduction of **CVE-2022-2590**, a
copy-on-write (COW) race condition in the Linux kernel that lets an
**unprivileged** user write to a **read-only** shared-memory (shmem/tmpfs) file.

> ⚠️ **Disclaimer.** For authorized educational use in CMPE 410 only. All testing
> is performed inside an isolated virtual machine running a deliberately
> vulnerable kernel. Do not run any of this against systems you do not own or
> have explicit permission to test.

--

## 1. Summary

| Field | Value |
|-------|-------|
| CVE | CVE-2022-2590 |
| Class | CWE-362 — Race Condition |
| CVSS 3.1 | 7.0 (High) — `AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` |
| Affected | Linux **≥ 5.16** on **x86-64 / aarch64**, built with `CONFIG_USERFAULTFD=y` |
| Fixed in | 5.19.6 and 6.0 (fix commit `5535be3099717646781ce1540cf725965d680e7b`) |
| Introduced by | commit `9ae0f87d009c` ("mm/shmem: unconditionally set pte dirty in mfill_atomic_install_pte") |
| Impact | Unprivileged write to read-only shmem/tmpfs files; bypass of memfd write sealing |

It is a "Dirty COW" (CVE-2016-5195) style flaw, but limited to shared memory, so
it corrupts **data integrity** rather than granting root.

---

## 2. Root Cause

The vulnerability is a race in the kernel's COW handling of read-only shared
mappings:

1. `UFFDIO_CONTINUE` (userfaultfd *minor* fault handling) installs a page-table
   entry for an existing shmem page. Since commit `9ae0f87d009c`,
   `mfill_atomic_install_pte()` sets the PTE **dirty** unconditionally — even for
   a read-only mapping.
2. The pre-fix GUP logic (`can_follow_write_pte()` + `FOLL_COW`) treated a
   **dirty PTE** as evidence that COW had already been resolved, so a
   `FOLL_FORCE` write was allowed to proceed.
3. Writing through `/proc/<pid>/mem` (which uses `FOLL_FORCE`) therefore reaches
   the read-only shmem page and modifies it, bypassing the file's permissions
   and any memfd write seal.

Winning the race requires interleaving `userfaultfd`/`UFFDIO_CONTINUE`,
`madvise(MADV_DONTNEED)`, and the forced write so that `__get_user_pages()`
retries and lands on the dirty, writable PTE.

Only **x86-64** and **aarch64** are affected because only they implement
`CONFIG_HAVE_ARCH_USERFAULTFD_MINOR`.

---

## 3. Repository Contents

| File | Description |
|------|-------------|
| `README.md` | This document |
| `poc.c` | Proof-of-concept (modified reproducer, from the referenced analysis) |
| `poc_deayzl.patch` | Kernel source patch that linearizes the race for reliable reproduction |
| `report.pdf` | Full project report |
| `img/` | Screenshots used in the report |

---

## 4. Building the Vulnerable Environment

**Host:** VirtualBox VM, Ubuntu 22.04 (Desktop or Server), ≥ 4 GB RAM, ≥ 30 GB
disk, ≥ 2 vCPU. Everything below runs **inside** the VM.

### 4.1 Install build dependencies

```bash
sudo apt update
sudo apt install -y build-essential libncurses-dev bison flex libssl-dev \
    libelf-dev dwarves git
```

### 4.2 Get and patch the kernel source (v6.0-rc1)

```bash
git clone --depth 1 --branch v6.0-rc1 \
    https://github.com/torvalds/linux.git
cd linux
patch -p1 < ../poc_deayzl.patch     # linearizes the race
```

### 4.3 Configure

```bash
cp /boot/config-"$(uname -r)" .config
scripts/config --enable  CONFIG_USERFAULTFD
scripts/config --disable SYSTEM_TRUSTED_KEYS
scripts/config --disable SYSTEM_REVOCATION_KEYS
make olddefconfig
```

### 4.4 Build and install

```bash
make -j"$(nproc)"
sudo make modules_install
sudo make install
sudo update-grub
sudo reboot
```

At the GRUB menu choose **Advanced options for Ubuntu → the 6.0.0-rc1 kernel**,
then confirm:

```bash
uname -r        # expect 6.0.0-rc1...
```

### 4.5 Allow unprivileged userfaultfd

```bash
sudo sysctl vm.unprivileged_userfaultfd=1
```

---

## 5. Running the PoC

```bash
# as root: create a read-only shmem file the attacker must NOT be able to write
sudo sh -c 'echo "this is root-owned, read-only content" > /dev/shm/foo'
sudo chmod 0404 /dev/shm/foo
ls -l /dev/shm/foo

# as an unprivileged user:
gcc -o poc poc.c -lpthread
./poc /dev/shm/foo "PWNED-by-unprivileged-user"

# check the result
cat /dev/shm/foo
```

**Expected result:** `/dev/shm/foo` now contains the attacker's string even
though the unprivileged user had no write permission — demonstrating the
integrity violation. (A race may need several attempts.)

---

## 6. Mitigation

- **Patch:** upgrade to Linux **5.19.6 / 6.0 or later**. The fix (`mm/gup: fix
  FOLL_FORCE COW security issue and remove FOLL_COW`) removes `FOLL_COW` and
  decides writability from `PageAnonExclusive()` instead of the dirty bit.
- **Hardening (unpatched systems):** set `vm.unprivileged_userfaultfd=0` to deny
  unprivileged userfaultfd, which blocks the trigger used here.

---

## 7. References

1. NVD — CVE-2022-2590: https://nvd.nist.gov/vuln/detail/CVE-2022-2590
2. D. Hildenbrand, oss-security disclosure (2022-08-08):
   https://www.openwall.com/lists/oss-security/2022/08/08/1
3. Fix commit / discussion: https://lore.kernel.org/linux-mm/20220808073232.8808-1-david@redhat.com/
4. MITRE CWE-362: https://cwe.mitre.org/data/definitions/362.html
5. Red Hat advisory: https://access.redhat.com/security/cve/cve-2022-2590
6. Reference analysis repo: https://github.com/hyeonjun17/CVE-2022-2590-analysis
