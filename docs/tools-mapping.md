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
from the existing raw GuestInfo evidence. Distribution package versions and
backports need distribution advisories. Other raw codes, CVEs and package
platforms need their own reviewed sources. No new real cross-platform scan was
run for this local projection. VKS chained-upgrade and vSAN S3 contracts remain
in the wider task.

## Structured platform exceptions

Advisory rows now expose `platform_exceptions`: Windows32-bit fixed subrelease12.4.10 (included in12.5.5) or12.4.11 (included in12.5.6), with the advisory URL. Their raw_code and tools_build remain null: the reviewed official raw-code table has no matching row. The Linux open-vm-tools exception records distribution_vendor as the version provider, with fixed_version null. Exact raw12426/12427 and release-like strings stay unmapped. These are advisory branch facts; installed platform/applicability remains unknown.

## Linux vendor snapshots

CVE-2026-123918 advisory rows carry selected distribution_rows reviewed2026-12-17. Ubuntu26.10/26.04/24.04/22.04 remain Needs evaluation; Debian bookworm/trixie list vulnerable packages, forky/sid list fixed2:13.1.10-1; Red Hat Enterprise Linux7..10 list Fix deferred. Each row retains its vendor URL and nullable fixed_version. These snapshots are separate from upstream Tools fixes and observed guest package evidence; applicability/current_verdict stay unknown. Other releases/distributions and later updates need fresh vendor evidence.

The catalog now includes all114 distinct raw codes from the reviewed official version-table snapshot. The table above highlights selected recent rows.51 older rows lack a published Tools build, kept null; unreviewed package architectures stay an empty list. Subrelease12.4.10/11 remains absent from that source, so inferred12426/12427 stay unmapped. The source SHA256 and distinct row count are stored in the JSON.
