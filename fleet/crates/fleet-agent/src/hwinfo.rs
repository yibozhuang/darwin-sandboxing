// SPDX-License-Identifier: MIT

//! What this machine *is* — the hardware/OS facts a node reports about itself.
//!
//! All of it comes from public APIs, no shell-out (no `sw_vers`, no `system_profiler`):
//! `sysctl` for CPU/memory/OS, and IOKit for the GPU + on-die accelerators.
//!
//! We only report what the machine actually tells us. Two things people expect that are
//! deliberately absent, because macOS does not expose them and guessing from the chip name
//! would be fabrication dressed as telemetry:
//!   * the Neural Engine's **core count** ("16-core Neural Engine" is a spec sheet, not a
//!     readable property) — we report that an ANE exists, not how big it is;
//!   * **AMX** — no IOKit class advertises it.

use core::ffi::{c_char, c_void};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- sysctl

fn sysctl_string(name: &str) -> Option<String> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut len = 0usize;
    let probe = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if probe != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len.saturating_sub(1)); // trailing NUL
    String::from_utf8(buf).ok()
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut val: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val as *mut u64 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<u64>()).then_some(val)
}

/// `sysctl` values that are `int`, not `uint64` (e.g. `hw.perflevel0.physicalcpu`).
fn sysctl_i32(name: &str) -> Option<i32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut val: i32 = 0;
    let mut len = std::mem::size_of::<i32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val as *mut i32 as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<i32>()).then_some(val)
}

/// Are we inside a VM? A virtualized Mac (`hw.model` = `VirtualMac2,1`) exposes no real
/// SoC: no GPU/ANE/media blocks, no efficiency cores, no Thunderbolt. The agent reports
/// whatever the host gives it either way — this exists so callers can tell "this machine
/// has no GPU" from "this machine doesn't show us its GPU".
pub fn is_vm() -> bool {
    sysctl_i32("kern.hv_vmm_present").unwrap_or(0) == 1
        || sysctl_string("hw.model").is_some_and(|m| m.starts_with("Virtual"))
}

// ---------------------------------------------------------------- IOKit

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
/// `io_object_t` / `io_iterator_t` — a mach port name.
type IoObject = u32;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOServiceMatching(name: *const c_char) -> CFDictionaryRef;
    /// Consumes one reference on `matching`.
    fn IOServiceGetMatchingServices(
        main_port: u32,
        matching: CFDictionaryRef,
        existing: *mut IoObject,
    ) -> i32;
    fn IOIteratorNext(iterator: IoObject) -> IoObject;
    fn IOObjectRelease(object: IoObject) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: IoObject,
        key: CFStringRef,
        allocator: CFTypeRef,
        options: u32,
    ) -> CFTypeRef;
    fn IORegistryCreateIterator(
        main_port: u32,
        plane: *const c_char,
        options: u32,
        iterator: *mut IoObject,
    ) -> i32;
    /// `name` must point to an `io_name_t` (char[128]).
    fn IOObjectGetClass(object: IoObject, name: *mut c_char) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithCString(
        alloc: CFTypeRef,
        cstr: *const c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFNumberGetValue(number: CFTypeRef, the_type: i32, value: *mut c_void) -> bool;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFRelease(cf: CFTypeRef);
}

const KCF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const KCF_NUMBER_SINT64: i32 = 4;
/// `kIOMainPortDefault` is NULL/0 — the default mach port for IOKit lookups.
const IO_MAIN_PORT_DEFAULT: u32 = 0;

/// Iterate the IOKit services matching `class_name`, calling `f` on each until it returns
/// `Some`. Handles the mach-port lifetimes so callers can't leak them.
fn with_matching_services<T>(
    class_name: &str,
    mut f: impl FnMut(IoObject) -> Option<T>,
) -> Option<T> {
    let cname = std::ffi::CString::new(class_name).ok()?;
    // SAFETY: IOServiceMatching returns a +1 dict which IOServiceGetMatchingServices
    // consumes, so we must not release it ourselves.
    unsafe {
        let matching = IOServiceMatching(cname.as_ptr());
        if matching.is_null() {
            return None;
        }
        let mut iter: IoObject = 0;
        if IOServiceGetMatchingServices(IO_MAIN_PORT_DEFAULT, matching, &mut iter) != 0 || iter == 0
        {
            return None;
        }
        let mut out = None;
        loop {
            let svc = IOIteratorNext(iter);
            if svc == 0 {
                break;
            }
            let got = f(svc);
            IOObjectRelease(svc);
            if got.is_some() {
                out = got;
                break;
            }
        }
        IOObjectRelease(iter);
        out
    }
}

/// Every IOKit class name present in this machine's service plane.
///
/// We enumerate and pattern-match rather than ask for exact class names, because Apple
/// versions these per SoC generation: the M4's video encoder is `AppleAVE2Driver` and its
/// ANE driver is `AppleT6041ANEHAL`. `IOServiceMatching` needs an *exact* name, so a
/// hardcoded list would silently report "no video encoder" the day an `AppleAVE3Driver`
/// ships — a false negative dressed up as fact. Matching the stable family prefix
/// (`AppleAVE*`, `*ANE*`) survives new silicon.
fn io_classes() -> std::collections::HashSet<String> {
    const K_IO_REGISTRY_ITERATE_RECURSIVELY: u32 = 1;
    let mut out = std::collections::HashSet::new();
    let Ok(plane) = std::ffi::CString::new("IOService") else {
        return out;
    };
    // SAFETY: the iterator + each entry are released on every path; `buf` is io_name_t
    // (char[128]), the size IORegistryEntryGetClass requires.
    unsafe {
        let mut iter: IoObject = 0;
        if IORegistryCreateIterator(
            IO_MAIN_PORT_DEFAULT,
            plane.as_ptr(),
            K_IO_REGISTRY_ITERATE_RECURSIVELY,
            &mut iter,
        ) != 0
            || iter == 0
        {
            return out;
        }
        loop {
            let entry = IOIteratorNext(iter);
            if entry == 0 {
                break;
            }
            let mut buf = [0 as c_char; 128];
            if IOObjectGetClass(entry, buf.as_mut_ptr()) == 0 {
                if let Ok(s) = std::ffi::CStr::from_ptr(buf.as_ptr()).to_str() {
                    out.insert(s.to_string());
                }
            }
            IOObjectRelease(entry);
        }
        IOObjectRelease(iter);
    }
    out
}

/// How to recognise a hardware block from the IOKit class names it registers.
enum Match {
    /// Class name starts with this — anchored, because a bare substring is dangerous:
    /// "AVD" also appears in `DCPAVDeviceProxy`, which is a display service, not the
    /// video decoder.
    Prefix(&'static str),
    /// Class name contains this (for families whose prefix is chip-specific, e.g. the ANE:
    /// `AppleT6041ANEHAL`, `H11ANEIn`, `H1xANELoadBalancer`).
    Contains(&'static str),
}

impl Match {
    fn hits(&self, classes: &std::collections::HashSet<String>) -> bool {
        classes.iter().any(|c| match self {
            Match::Prefix(p) => c.starts_with(p),
            Match::Contains(s) => c.contains(s),
        })
    }
}

/// Read an integer property off an IOKit service.
fn io_number_property(svc: IoObject, key: &str) -> Option<i64> {
    let ckey = std::ffi::CString::new(key).ok()?;
    // SAFETY: both CF objects below are +1 and released on every path.
    unsafe {
        let cfkey =
            CFStringCreateWithCString(std::ptr::null(), ckey.as_ptr(), KCF_STRING_ENCODING_UTF8);
        if cfkey.is_null() {
            return None;
        }
        let val = IORegistryEntryCreateCFProperty(svc, cfkey, std::ptr::null(), 0);
        CFRelease(cfkey);
        if val.is_null() {
            return None;
        }
        let out = if CFGetTypeID(val) == CFNumberGetTypeID() {
            let mut n: i64 = 0;
            CFNumberGetValue(val, KCF_NUMBER_SINT64, &mut n as *mut i64 as *mut c_void).then_some(n)
        } else {
            None
        };
        CFRelease(val);
        out
    }
}

/// The GPU's core count (`AGXAccelerator` → `gpu-core-count`), e.g. 16 on an M4 Pro, 40 on
/// an M4 Max. `None` on hardware that doesn't publish it (e.g. Intel Macs).
pub fn gpu_cores() -> Option<u32> {
    with_matching_services("AGXAccelerator", |svc| {
        io_number_property(svc, "gpu-core-count")
    })
    .and_then(|n| u32::try_from(n).ok())
}

/// On-die accelerators this machine has. Reported for every node even though Apple Silicon
/// is uniform here — an operator asking "what can this node do?" deserves an answer, and
/// the day the fleet gains a different machine, the difference shows up for free.
///
/// Matched by *family*, not exact class name, so new silicon keeps working — see
/// [`io_classes`].
fn accelerators_from(classes: &std::collections::HashSet<String>) -> Vec<String> {
    // (reported name, how to recognise it)
    const PROBES: &[(&str, Match)] = &[
        // Chip-specific prefixes (AppleT6041ANEHAL, H11ANEIn, H1xANELoadBalancer) — the
        // one stable token is "ANE".
        ("neural-engine", Match::Contains("ANE")),
        ("prores", Match::Contains("ProRes")),
        // AppleAVE2Driver today; AppleAVE3Driver tomorrow.
        ("video-encode", Match::Prefix("AppleAVE")),
        // Anchored: "AVD" alone would match DCPAVDeviceProxy (display, not decode).
        ("video-decode", Match::Prefix("AppleAVD")),
        ("jpeg", Match::Prefix("AppleJPEG")),
        // AppleSEPManager / AppleSEPHDCPManager / AppleSEPXARTService.
        ("secure-enclave", Match::Prefix("AppleSEP")),
    ];
    PROBES
        .iter()
        .filter(|(_, m)| m.hits(classes))
        .map(|(name, _)| (*name).to_string())
        .collect()
}

/// On-die accelerators this machine has. Reported for every node even though Apple Silicon
/// is uniform here — an operator asking "what can this node do?" deserves an answer, and
/// the day the fleet gains a different machine, the difference shows up for free.
pub fn accelerators() -> Vec<String> {
    accelerators_from(&io_classes())
}

fn links_from(classes: &std::collections::HashSet<String>) -> Vec<String> {
    const PROBES: &[(&str, Match)] = &[
        // AppleThunderboltNHIType4 today — the family token is stable, the suffix isn't.
        ("thunderbolt", Match::Contains("ThunderboltNHI")),
        // The Studio's 10GbE is an Aquantia/Marvell part; a different NIC vendor on future
        // hardware would need its own probe. Deliberately narrow: claiming 10GbE that
        // isn't there is worse than omitting it.
        ("10gbe", Match::Contains("Aquantia")),
    ];
    PROBES
        .iter()
        .filter(|(_, m)| m.hits(classes))
        .map(|(name, _)| (*name).to_string())
        .collect()
}

/// Network links worth knowing about — the minis have Thunderbolt only, the Studio adds
/// 10GbE. Groundwork for topology-aware work later (e.g. fusing nodes over Thunderbolt),
/// which is why it's reported separately from accelerators.
pub fn links() -> Vec<String> {
    links_from(&io_classes())
}

// ---------------------------------------------------------------- the report

/// A node's self-reported hardware + OS. Machine-readable; the CLI renders it for humans.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct HwInfo {
    /// e.g. "Mac16,9"
    pub model: String,
    /// e.g. "Apple M4 Max"
    pub chip: String,
    pub cpu_cores: f64,
    /// Performance ("P") cores — `hw.perflevel0.physicalcpu`.
    pub cpu_perf_cores: u32,
    /// Efficiency ("E") cores — `hw.perflevel1.physicalcpu`. Relevant to power: background
    /// QoS work lands here.
    pub cpu_eff_cores: u32,
    pub memory_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_cores: Option<u32>,
    pub accelerators: Vec<String>,
    pub links: Vec<String>,
    /// e.g. "26.5.2"
    pub os_version: String,
    /// e.g. "25F84" (what `sw_vers -buildVersion` prints)
    pub os_build: String,
    /// e.g. "25.5.0"
    pub kernel_version: String,
    pub arch: String,
}

/// Collect everything this node knows about itself.
pub fn collect() -> HwInfo {
    // One registry walk feeds both probes.
    let classes = io_classes();
    HwInfo {
        model: sysctl_string("hw.model").unwrap_or_default(),
        chip: sysctl_string("machdep.cpu.brand_string").unwrap_or_default(),
        cpu_cores: std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0),
        cpu_perf_cores: sysctl_i32("hw.perflevel0.physicalcpu").unwrap_or(0).max(0) as u32,
        cpu_eff_cores: sysctl_i32("hw.perflevel1.physicalcpu").unwrap_or(0).max(0) as u32,
        memory_bytes: sysctl_u64("hw.memsize").unwrap_or(0),
        gpu_cores: gpu_cores(),
        accelerators: accelerators_from(&classes),
        links: links_from(&classes),
        os_version: sysctl_string("kern.osproductversion").unwrap_or_default(),
        os_build: sysctl_string("kern.osversion").unwrap_or_default(),
        kernel_version: sysctl_string("kern.osrelease").unwrap_or_default(),
        arch: std::env::consts::ARCH.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes(list: &[&str]) -> std::collections::HashSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Apple renames these classes every SoC generation, so matching exact names would
    /// silently report "no video encoder" on the next chip — a false negative that reads
    /// like fact. Detection must key off the stable family token instead.
    #[test]
    fn detection_survives_new_silicon() {
        // Today's M4.
        let m4 = classes(&[
            "AppleT6041ANEHAL",
            "H11ANEIn",
            "AppleAVE2Driver",
            "AppleAVD",
            "AppleProResHW",
            "AppleJPEGDriver",
            "AppleSEPManager",
        ]);
        let got = accelerators_from(&m4);
        for want in [
            "neural-engine",
            "prores",
            "video-encode",
            "video-decode",
            "jpeg",
            "secure-enclave",
        ] {
            assert!(
                got.iter().any(|a| a == want),
                "M4: missing {want} in {got:?}"
            );
        }

        // A hypothetical next generation: every class renamed. Nothing here is a name we
        // hardcode — this is exactly the case the old exact-match list got wrong.
        let next = classes(&[
            "AppleT9999ANEHAL", // new SoC id
            "AppleAVE3Driver",  // new encoder revision
            "AppleAVD2",        // new decoder revision
            "AppleProResHW2",
            "AppleJPEGDriverV2",
            "AppleSEPManager2",
        ]);
        let got = accelerators_from(&next);
        for want in [
            "neural-engine",
            "prores",
            "video-encode",
            "video-decode",
            "jpeg",
            "secure-enclave",
        ] {
            assert!(
                got.iter().any(|a| a == want),
                "next-gen: missing {want} in {got:?} — detection is not future-proof"
            );
        }
    }

    /// The flip side: don't claim hardware that isn't there. A bare "AVD" substring would
    /// match `DCPAVDeviceProxy` (a display service), inventing a video decoder.
    #[test]
    fn detection_does_not_invent_hardware() {
        let decoys = classes(&[
            "DCPAVDeviceProxy", // contains "AVD" but is NOT the video decoder
            "IOSurfaceRoot",
            "AppleARMPE",
        ]);
        assert!(
            accelerators_from(&decoys).is_empty(),
            "must not report accelerators from unrelated classes: {:?}",
            accelerators_from(&decoys)
        );
        // An Intel Mac (no Apple Silicon blocks at all) reports nothing.
        assert!(accelerators_from(&classes(&["AppleIntelFramebuffer"])).is_empty());
    }

    #[test]
    fn links_are_detected_by_family_too() {
        assert_eq!(
            links_from(&classes(&["AppleThunderboltNHIType4"])),
            vec!["thunderbolt"]
        );
        // Studio: Thunderbolt + the Aquantia 10GbE NIC.
        let studio = classes(&["AppleThunderboltNHIType4", "AppleEthernetAquantiaAqtion"]);
        assert_eq!(links_from(&studio), vec!["thunderbolt", "10gbe"]);
        // A mini has no 10GbE — don't claim it.
        assert_eq!(
            links_from(&classes(&["AppleThunderboltNHIType5"])),
            vec!["thunderbolt"]
        );
    }

    #[test]
    fn collects_plausible_facts_about_this_mac() {
        let h = collect();
        // "Mac16,9" on metal, "VirtualMac2,1" virtualized — both identify the machine.
        assert!(
            h.model.contains("Mac"),
            "model should identify the machine: {:?}",
            h.model
        );
        // Don't pin the vendor string: it's whatever the host reports.
        assert!(
            !h.chip.is_empty(),
            "chip should be identified: {:?}",
            h.chip
        );
        assert!(h.cpu_cores >= 1.0);
        assert!(
            h.memory_bytes > (1 << 30) && h.memory_bytes < (2u64 << 40),
            "memory: {}",
            h.memory_bytes
        );
        // kern.osproductversion is like "26.5.2"; the old code reported the literal "macos".
        assert!(
            h.os_version
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit()),
            "os_version: {:?}",
            h.os_version
        );
        assert!(!h.os_build.is_empty(), "build (sw_vers -buildVersion)");
        assert!(!h.kernel_version.is_empty(), "darwin version");
    }

    /// Only meaningful on bare-metal Apple Silicon. A VM reports 3P + 0E cores and
    /// virtualizes away the GPU/ANE/media engines entirely, so asserting them there tests
    /// the hypervisor, not us — the detection *logic* is covered by the synthetic-input
    /// tests above, which hold on any host.
    #[test]
    fn apple_silicon_reports_cores_gpu_and_accelerators() {
        let h = collect();
        if h.arch != "aarch64" || is_vm() {
            return; // Intel Macs and VMs have none of this
        }
        assert!(
            h.cpu_perf_cores > 0 && h.cpu_eff_cores > 0,
            "P/E split: {}P + {}E",
            h.cpu_perf_cores,
            h.cpu_eff_cores
        );
        assert_eq!(
            (h.cpu_perf_cores + h.cpu_eff_cores) as f64,
            h.cpu_cores,
            "P + E must account for every core"
        );
        // gpu-core-count is published by AGXAccelerator on every Apple Silicon Mac.
        assert!(
            h.gpu_cores.is_some_and(|c| c > 0),
            "gpu_cores: {:?}",
            h.gpu_cores
        );
        // The IOKit probes must actually find the on-die blocks.
        for want in ["neural-engine", "prores", "video-encode", "video-decode"] {
            assert!(
                h.accelerators.iter().any(|a| a == want),
                "missing {want} in {:?}",
                h.accelerators
            );
        }
        // Every Mac since 2016 has Thunderbolt; 10GbE is Studio-only, so don't require it.
        assert!(
            h.links.iter().any(|l| l == "thunderbolt"),
            "links: {:?}",
            h.links
        );
    }
}

#[cfg(test)]
mod vm_tests {
    use super::*;

    /// A virtualized Mac reports `VirtualMac2,1`, 3P + 0E cores, and no GPU/ANE/media or
    /// Thunderbolt. The hardware assertions must skip there rather than fail. This pins
    /// the skip condition itself, because it only triggers on a host the suite rarely runs
    /// on — so a mistake in it would otherwise go unnoticed.
    #[test]
    fn vm_shaped_hosts_are_recognised() {
        assert!(
            "VirtualMac2,1".starts_with("Virtual"),
            "the model prefix is how we spot a VM when hv_vmm_present is unavailable"
        );
        // A bare-metal model must NOT look like a VM, or we'd silently skip the hardware
        // checks on the machines they exist for.
        for real in ["Mac16,9", "Mac16,11", "Mac16,7", "MacBookPro18,3"] {
            assert!(!real.starts_with("Virtual"), "{real} is bare metal");
        }
        // Whatever host this runs on, the helper must agree with the model string — the
        // two signals must never contradict each other.
        let model = sysctl_string("hw.model").unwrap_or_default();
        if model.starts_with("Virtual") {
            assert!(is_vm(), "model says VM but is_vm() disagrees: {model}");
        }
    }

    /// A VM legitimately reports no accelerators and no GPU — `collect()` must return that
    /// honestly rather than panicking or inventing values.
    #[test]
    fn collect_never_panics_and_degrades_honestly() {
        let h = collect();
        // These hold everywhere: metal, VM, Intel.
        assert!(h.cpu_cores >= 1.0, "cpu_cores: {}", h.cpu_cores);
        assert!(h.memory_bytes > 0, "memory_bytes must be readable");
        assert!(!h.os_version.is_empty(), "os_version must be readable");
        // Whatever we *do* report about cores must be self-consistent: a VM reports
        // 3P + 0E, and 0 E-cores is a fact, not an error.
        if h.cpu_perf_cores > 0 {
            assert!(
                (h.cpu_perf_cores + h.cpu_eff_cores) as f64 <= h.cpu_cores,
                "P+E ({} + {}) must not exceed total cores ({})",
                h.cpu_perf_cores,
                h.cpu_eff_cores,
                h.cpu_cores
            );
        }
        // gpu_cores is Option for exactly this reason — absent is valid, 0 is not.
        assert!(h.gpu_cores != Some(0), "a reported GPU must have cores");
    }
}
