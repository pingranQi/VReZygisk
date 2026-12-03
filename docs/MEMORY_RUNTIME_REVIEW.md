# Memory Runtime Porting Review

Status: source audit plus allocator-wrapper ABI correction. Mapping behavior has not been changed.

## Baseline

Target: `pingranQi/Vrezygisk`, branch `main`, base commit
`e22dc4ccadd68dd970ceac6f4991ec78d322c20b`.

The target already contains a post-specialization maps-replacement implementation in
`loader/src/injector/hiding.c` and allocator wrappers in
`loader/src/injector/alloc.c`. This is not a clean upstream Zygisk Next baseline:
the README documents ARM64-only builds, API 25+, NDK r30 LTS, C core code,
KernelSU and APatch/Magisk flavors, PLTI, and CSOLoader.

## Reference-source observations

- YukiZygisk: Apache-2.0. Its `process_maps.cpp/.hpp` provides a strict,
  bounded-field parser for `/proc/self/maps`, validates permissions and
  address ordering, and discards partial snapshots on parse/allocation/read
  errors. This is a useful parser-quality reference; it is not a license to
  transplant unrelated implementation details without preserving notices.
- OnyxZygisk: AGPL-3.0. Its `clean.cpp` contains several independent runtime
  cleanup mechanisms. Its virtual-map replacement routine illustrates why
  replacement, permission restoration, and mapping lifetime need explicit
  error handling; it must not be treated as a drop-in component.
- VexZygisk: source includes a C implementation of map selection and
  replacement. Its comments emphasize exact path identity, private mappings,
  device checks, and avoiding mutation while a maps stream is being traversed.
- NyaZygisk: source includes a C++ cleanup implementation and a different
  build/dependency layout. Its CFI-shadow and runtime cleanup code is not
  directly portable into this C18 target.

## Correctness risks to resolve before changing runtime behavior

1. A maps snapshot can become stale before a mapping is changed. Every selected
   range must be revalidated immediately before an operation; a failed or
   partial validation must abort the pass.
2. Replacing a mapping while another thread executes or reads it can crash the
   process. The call site must establish and document a safe lifecycle point;
   a post-specialization callback alone is not proof that all relevant threads
   are quiescent on every supported Android build.
3. Every temporary mapping and descriptor needs a single, explicit owner.
   Success and failure paths must distinguish whether `mremap(MREMAP_FIXED)`
   consumed the source mapping.
4. Permission changes must be transactional. If a temporary permission change
   succeeds and a later step fails, restore the original protection and report
   restoration failure separately.
5. Page alignment, arithmetic overflow, zero-length ranges, and address-space
   bounds must be checked before `mmap`, `mprotect`, `mremap`, or
   `ftruncate`.
6. Executable mappings must follow W^X policy and Android kernel/SELinux
   behavior. Do not assume `MFD_EXEC`, executable memfd mappings, or anonymous
   executable mappings are universally available.
7. The parser must preserve paths containing spaces and the optional
   ` (deleted)` suffix, reject malformed records, and never act on a partial
   snapshot.
8. Allocator wrappers must obey the allocator ABI. The original custom
   `realloc` copied `malloc_usable_size()` bytes rather than the caller's
   requested object size. The branch now delegates `realloc` to Bionic, which
   preserves the platform's failure and zero-size semantics. `free` still
   wipes only the allocator-reported usable extent using volatile stores.
9. Native logging, error paths, and cleanup must not allocate recursively
   through the wrapped allocator.
10. Runtime behavior needs device tests across API 25+, current Android
    releases, supported root backends, and kernels with differing executable
    memfd policies. CI success on one build flavor is not runtime proof.

## Implemented on the working branch

- `loader/src/injector/alloc.c`: replaced the custom `realloc` emulation with
  `__real_realloc`; retained pre-free wiping through a volatile byte loop.
  This avoids copying allocator slack bytes and delegates edge-case behavior
  to Bionic. It does not guarantee wiping an old block moved internally by
  `realloc`; guaranteeing that would require tracking each allocation's
  requested size from allocation time, which this linker-wrap setup does not
  currently do.
- `tests/host/test_alloc.c` and `tests/host/run.sh`: added host regression
  coverage for full usable-extent wiping, null free, null-pointer realloc,
  failed realloc preservation, successful growth/data preservation, and
  zero-size delegation. The
  test runner uses ASan/UBSan when the host compiler supports them and falls
  back to strict warning-enabled compilation otherwise.
- `.github/workflows/ci.yml`: run the host allocator regression suite before
  the NDK flavor build matrix.

## Additional generic range-safety work

- Added `loader/src/common/memory_range.h` with checked half-open range
  validation and page-span calculation. It rejects zero-length ranges,
  non-power-of-two page sizes, pointer/size arithmetic overflow, and invalid
  output pointers. Outputs are written only after all checks succeed.
- Added host regression coverage for aligned and unaligned ranges, page
  boundary crossings, invalid page sizes, address-space overflow, and
  unchanged outputs on failure. This helper is standalone and is not wired
  into process-observation or mapping-replacement behavior.

- Extended `tests/host/test_memory_range.c` with 100,000 deterministic
  property-style cases using a fixed LCG seed. The checks assert alignment,
  coverage of the requested interval, and minimal page-span size. CI runs
  this together with allocator and basic range tests.

## Proposed implementation sequence

1. Add host-testable parsing and range-validation code with malformed-input,
   overflow, ordering, deleted-path, and whitespace cases.
2. Add a mapping transaction abstraction for ordinary anonymous mappings:
   acquire, copy, protect, commit, rollback, and release. Keep it independent
   from process-observation or concealment behavior.
3. Add runtime precondition checks and a no-op/diagnostic mode so device
   compatibility can be measured without replacing live mappings.
4. Add stress tests for concurrent map changes, partial failures, allocation
   failures, and repeated invocation.
5. Only after those tests pass, review any runtime integration separately.
6. Keep each upstream reference's license and attribution in a provenance
   record; do not copy code across incompatible terms.

## Validation gates

- Both KernelSU and APatch distribution flavors compiled with the
  repository-pinned Android NDK 30.0.16248370 in GitHub Actions run
  `47090305183` (commit `73b73bb41631e7143aca989b97d1fb7b81063896`).
  Both build jobs, archive-layout checks, and artifact uploads succeeded.
- Allocator and checked memory-range host regression tests passed in the CI
  host-test step. The range test was also run locally with ASan/UBSan.
- Run host tests under ASan/UBSan where the code can be isolated from Android.
- Run Android instrumentation/stress tests on API 25, API 29/30, API 31+,
  and at least one recent GKI device.
- Capture logcat and kernel AVC denials for failures.
- Verify that failed operations leave the original mapping and protections
  intact, and that no descriptor or temporary VMA leaks remain.
- Do not describe the work as complete until the build matrix and device tests
  have actually run.


## Generic resource lifecycle implementation

- Added `loader/src/common/resource_lifecycle.h`, a syscall-free C11 ownership
  primitive. It is not wired into the injector or any mapping-replacement path.
- Ownership transfers only after successful adoption. Invalid/failed adoption
  leaves cleanup responsibility with the caller.
- Release is serialized; successful release clears the handle exactly once.
  Failed release retains ownership, records the callback error, and permits an
  explicit retry. Repeated release after success returns NOT_OWNED.
- Protection changes retain the original protection only after a successful
  callback. Release is blocked until restoration succeeds. A restoration
  failure records both the error and RESOURCE_RESTORE_FAILED while retaining
  the resource for recovery.
- Added `tests/host/test_resource_lifecycle.c`: unique ownership, invalid
  adoption, partial-initialization rollback, duplicate release, release
  failure/retry, protection-change failure, protection-restore failure and
  recovery, and 24-thread concurrent release.
- The callbacks execute while the object's spinlock is held. They must be
  bounded, non-blocking, and must not re-enter the same owner. This primitive
  serializes ownership operations; it does not make arbitrary accesses through
  a borrowed handle thread-safe.
- CI host tests compile with pthread and ASan/UBSan where available, falling
  back to strict warning-enabled compilation. The helper remains independent
  of Android syscalls and live process mappings.
