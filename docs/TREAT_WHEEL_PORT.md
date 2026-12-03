# Treat Wheel feature port

Upstream: https://github.com/PerformanC/Treat-Wheel-Zygisk  
Imported revision: `bed0c0a973503b1aef5f9324ec13dceabc0a8262`  
License: AGPL-3.0. The upstream LICENSE and NOTICE are retained in this directory.

## Integration

Treat Wheel is built as an internal ReZygisk API v5 module at
`/data/adb/modules/rezygisk/zygisk/arm64-v8a.so`. The daemon loads it after
third-party modules, so its mount-namespace decision is applied last. Its
companion entry is served by the existing ReZygisk companion process.

The upstream `/proc/self/maps` parser, maps data structures, maps hiding
routine, and constructor-time maps scan are deliberately excluded. The plugin
uses ReZygisk's `DLCLOSE_MODULE_LIBRARY` lifecycle option after post-specialize
instead of the upstream munmap interception/self-unmap sequence. The plugin is only unloaded after a successful atexit cleanup; if that cleanup is disabled or unavailable, it remains mapped to avoid dangling callbacks.

## Ported runtime features

- GSI environment marker cleanup.
- Zygote mount-entry buffer leak mitigation.
- ReVanced mount cleanup based on each module's `tw_config`.
- Custom font warm-up through Android Typeface JNI.
- Denylist logic inversion through ReZygisk mount-namespace snapshots.
- libc atexit registration cleanup before module unload.
- Linker/Frida trace cleanup using the upstream ELF symbol resolver.

## Excluded or not implemented upstream

- Maps parsing and maps hiding are not included.
- `disable_prop_spoofing` is retained as a compatibility setting only; this
  upstream revision has no property-spoofing execution path.
- The upstream settings WebUI is not imported. Settings are edited in the
  persistent state file.

## Configuration

Persistent settings are stored at `/data/adb/treat_wheel/state`. The default
file is created on first boot and preserved across module updates. Set a
`disable_...` value to `true` to disable that feature; set `ignoring=true`
to make the plugin skip processing.

The ReVanced companion scans active module directories for `tw_config` files
with:

```properties
module_type=revanced
allow_umount=true
```

After editing the state file, restart affected app processes (or reboot for a
clean full-process test).

## Compatibility and verification notes

- Built for `arm64-v8a`, Android API 25, using Android NDK
  30.0.16248370 and the ReZygisk API v5 layout.
- The upstream atexit and linker routines depend on private Bionic/linker
  symbols. Unsupported Android builds may report feature-specific failures;
  validate these routines on each Android release/device family.
- Custom font loading depends on the platform's private
  `Typeface.nativeWarmUpCache(String)` method.
- CI compilation/package success is not proof of runtime compatibility on
  every ROM or device.


## Build and smoke-test checklist

Build both supported root-manager flavors with the repository toolchain:

```sh
make ROOT_IMPL=ksu all
make ROOT_IMPL=apatch all
```

Verify each ZIP contains `zygisk/arm64-v8a.so` and `treat_wheel/state`. On-device smoke testing should cover one app on and one app off the denylist, ReVanced with a valid `tw_config`, a module supplying custom fonts, and system_server startup. Inspect `logcat -s TreatWheel` for feature-specific failures and `dmesg | grep -i avc` for SELinux denials.
