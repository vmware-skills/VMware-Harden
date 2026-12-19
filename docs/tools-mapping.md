# Tools release source matrix (unreleased)

Reported VM component evidence adds `mapping`, a local catalog lookup using the
exact raw code. The existing observed `release_version`, `platform` and
`architecture` remain null and `current_verdict` remains unknown. Package
availability is separate from the guest's installed OS, architecture and package.

## Reviewed raw codes

The [official version table](https://packages.vmware.com/tools/versions) maps
client code to guest Setup/About version and Tools build. Its ESXi columns
identify bundled delivery, not host compatibility or the installed Tools build.
Repeated ESXi rows for one code have the same Tools version/build.

| Raw code | Release | Tools build | Windows package directory |
| --- | --- | --- | --- |
| 12352 | 12.2.0 | 21223074 | [x64, x86](https://packages.vmware.com/tools/releases/12.2.0/windows/) |
| 12416 | 12.4.0 | 23259341 | [arm, x64, x86](https://packages.vmware.com/tools/releases/12.4.0/windows/) |
| 12448 | 12.5.0 | 24276846 | [arm, x64](https://packages.vmware.com/tools/releases/12.5.0/windows/) |
| 13312 | 13.0.0 | 24696409 | [arm, x64](https://packages.vmware.com/tools/releases/13.0.0/windows/) |
| 13322 | 13.0.10 | 25056151 | Package directory unverified |
| 12389 | 12.3.5 | 22544099 | [arm, x64, x86](https://packages.vmware.com/tools/releases/12.3.5/windows/) |
| 12453 | 12.5.5 | 25704436 | [arm, x64](https://packages.vmware.com/tools/releases/12.5.5/windows/) |
| 12454 | 12.5.6 | 25941300 | [arm, x64](https://packages.vmware.com/tools/releases/12.5.6/windows/) |
| 13349 | 13.1.5 | 25544008 | [arm, x64](https://packages.vmware.com/tools/releases/13.1.5/windows/) |
| 13350 | 13.1.6 | 25833820 | [arm, x64](https://packages.vmware.com/tools/releases/13.1.6/windows/) |
| 13354 | 13.1.10 | 25901045 | [arm, x64](https://packages.vmware.com/tools/releases/13.1.10/windows/) |

Architecture labels above are the publisher's directory labels. They are not
inferred from `guest_id`. Codes outside this reviewed subset, sentinels, numeric
inputs and release-like strings (such as `12.5.5`) produce `unmapped` with a gap;
there is no arithmetic conversion or nearest-version fallback.

## Advisory joins

`vmware_harden/tools_versions.json` stores source URLs, review date, advisory
matrix revision and portal update date separately. The table below summarizes
only two reviewed CVEs; the catalog is partial.

| Source | Matrix branch / OS | Fixed release and architecture caveat |
| --- | --- | --- |
| [VMSA-2026-0009.1 §3e](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495), CVE-2026-123894 | 13.x; 12.3/12.4/12.5; Windows | 13.1.5.0; 12.5.5. Windows 32-bit uses 12.4.10 included with 12.5.5. Matrix revision 2026-11-20. |
| [VMSA-2026-0011 §3u](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39626), CVE-2026-123918 | 13.x; 12.x/11.x; Windows/Linux | 13.1.10.0; 12.5.6.0. Windows 32-bit uses 12.4.11 included with 12.5.6. Linux fixes follow distribution vendors. Matrix revision 2026-11-24. |

Both portal pages show update date 2026-12-02. Neither matrix enumerates every
architecture. The two 32-bit subrelease raw codes are unverified in this subset.
The lookup attaches branch-matching advisory rows, including OS restrictions and
notes, but leaves `applicability: unknown`. It performs no version-based CVE
verdict or guest-identity inference.

## Remaining evidence

Actual guest package identity, architecture, OS and observation time are absent
from the existing raw GuestInfo evidence; the single Ubuntu sample below is a
separate direct observation, not a new cross-platform scan or evidence for other
systems. Distribution package versions and backports need distribution
advisories. Other raw codes, CVEs and package platforms need their own reviewed
sources. VKS chained-upgrade and vSAN S3 contracts remain in the wider task.

## Structured platform exceptions

Advisory rows now expose `platform_exceptions`: Windows32-bit fixed subrelease12.4.10 (included in12.5.5) or12.4.11 (included in12.5.6), with the advisory URL. Their raw_code and tools_build remain null: the reviewed official raw-code table has no matching row. The Linux open-vm-tools exception records distribution_vendor as the version provider, with fixed_version null. Exact raw12426/12427 and release-like strings stay unmapped. These are advisory branch facts; installed platform/applicability remains unknown.

## Linux vendor snapshots

CVE-2026-123918 advisory rows carry selected distribution_rows reviewed2026-12-17. Ubuntu26.10/26.04/24.04/22.04 remain Needs evaluation; Debian bookworm/trixie list vulnerable packages, forky/sid list fixed2:13.1.10-1; Red Hat Enterprise Linux7..10 list Fix deferred. Each row retains its vendor URL and nullable fixed_version. These snapshots are separate from upstream Tools fixes and observed guest package evidence; applicability/current_verdict stay unknown. Other releases/distributions and later updates need fresh vendor evidence.

The catalog now includes all114 distinct raw codes from the reviewed official version-table snapshot. The table above highlights selected recent rows.51 older rows lack a published Tools build, kept null; unreviewed package architectures stay an empty list. Subrelease12.4.10/11 remains absent from that source, so inferred12426/12427 stay unmapped. The source SHA256 and distinct row count are stored in the JSON.

## Observed scope (one Ubuntu sample)

One real sample pairs an installed Linux distribution package with raw code `12448` and a normalized guest/vCenter UUID match. It is a single Ubuntu 24.04.4 LTS (noble), Linux 6.8.0-155-generic, x86_64 VM. These observations do not generalize to other Linux distributions, architectures or package versions, Windows installations or other backport branches; those remain untested. A subsequent local package-record check is described below.

At 2026-12-19 08:00:30.711110Z to 08:00:30.788976Z, vCenter reported `toolsVersion` `12448`, `toolsVersionStatus2` `guestToolsUnmanaged`, `toolsRunningStatus` `guestToolsRunning`, `toolsInstallType` `guestToolsTypeOpenVMTools` and `guestId` `ubuntu64Guest`. At 2026-12-19 08:01:01.935873Z to 08:01:02.041307Z, guest commands reported Ubuntu 24.04.4 LTS (noble) (`/etc/os-release`), `Linux 6.8.0-155-generic x86_64` (`uname -srm`), `dpkg-query` `open-vm-tools` `2:12.5.0-1~ubuntu0.24.04.2` amd64 `install ok installed` (`open-vm-tools-desktop` not installed), and `vmware-toolbox-cmd -v` / `vmtoolsd -v` `12.5.0.51152` (build `24276846`). These are each endpoint's observed UTC clock windows; guest/client clock skew was not measured.

The catalog row and the guest platform have separate sources. The `12448` catalog row records upstream release `12.5.0`, Tools build `24276846`, and `Windows` package-directory labels `arm` and `x64` from the [official version table](https://packages.vmware.com/tools/versions) and the [12.5.0 Windows package directory](https://packages.vmware.com/tools/releases/12.5.0/windows/). Those architecture labels are publisher download-directory labels, not the installed guest platform, and they do not describe this Linux amd64 distribution package. The guest OS, architecture and package identity above come from the guest commands; vCenter supplies the raw code and guest metadata. A raw code cannot express Ubuntu's epoch, revision or backport patches, so the full dpkg version is kept.

The [Ubuntu noble-changes acceptance record](https://lists.ubuntu.com/archives/noble-changes/2025-September/050733.html) confirms the exact distribution package `2:12.5.0-1~ubuntu0.24.04.2` on the 12.5.0 backport branch with Ubuntu patches; [Ubuntu USN-7785-1](https://ubuntu.com/security/notices/USN-7785-1) lists the same Ubuntu 24.04 package. This checks package identity only, not an overall CVE verdict. `apt-cache policy` reported this installed version and a cached candidate `2:13.0.10-0ubuntu0.24.04.2`; no `apt update` or upgrade was run, so the candidate is neither the installed version nor proof of the live repository's latest state.

For direct DMI UUID pairing, an ordinary-user read (`cat /sys/class/dmi/id/product_uuid`) exited 1. After explicit user authorization, `sudo -S -p '' -- cat /sys/class/dmi/id/product_uuid` exited 0 with SSH exit 0 (guest 2026-12-19 11:22:39.594139Z to 11:22:39.644762Z; vCenter `config.uuid` 2026-12-19 11:23:00.884627Z to 11:23:00.966910Z). The literal UUID strings were not equal. Reversing byte order within `time_low` (4 bytes), `time_mid` (2 bytes) and `time_hi_and_version` (2 bytes) while leaving the last 8 bytes unchanged (`uuid.UUID(bytes=guest_uuid.bytes_le)`) produced an exact 128-bit match with the vCenter UUID; the Ubuntu noble [dmidecode manual](https://manpages.ubuntu.com/manpages/noble/man8/dmidecode.8.html) documents the little-endian first three SMBIOS 2.6+ fields. The vCenter UUID was unchanged since the package observation. The VM's vCenter BIOS and instance UUIDs matched prior approved Open-test evidence; SSH used the VM-reported address, retained the existing host key via `HostKeyAlias`, and enforced `StrictHostKeyChecking=yes`. Aggregated records hold pseudonymized UUIDs `[uuid:4fb78b2e3f26]` (guest DMI) and `[uuid:6e59cbbd35d1]` (vCenter, also the normalized guest value); raw unredacted UUIDs remain in the private evidence store and are not reproduced here. Private acceptance entry: TA-3019 #9/#13.

A subsequent read-only check of the same installed package ran on 2026-12-19. At 13:35:55Z, `dpkg -V open-vm-tools` exited 0 but reported eight missing paths: six man-page files plus the `man3` and `man9` directories. Independent comparison against the local dpkg `md5sums` record found 83 matching files, six missing files and zero content-hash mismatches among present files (89 listed). At 13:37:22Z, all 21 recorded conffiles matched. At 13:51:45Z, a read-only configuration check found all eight paths matched the current `path-exclude=/usr/share/man/*` rule, with no subsequent man-path inclusion. The current policy is consistent with these missing documentation paths; installation-time configuration and unpack/deletion history were not obtained, so historical causation remains unknown. Package-file completeness has not been established. These checks use local dpkg records and do not verify the vendor signature chain, original deb authenticity, all file metadata or whole-system integrity. Private acceptance entries: TA-3122 #11 and TA-3131 #6.
