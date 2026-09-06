// SPDX-License-Identifier: MIT

//! dsbx as a library.
//!
//! The binary is the product; this exists so the low-level **measurement** primitives can
//! be reused without shelling out to the CLI. Sampling a sandbox's resource use is a
//! per-tick operation on every sandbox of a node — a subprocess each time would storm the
//! machine at any real scale, and the alternative, reimplementing the syscalls elsewhere,
//! means a second copy of a kernel struct that must match `<sys/resource.h>` byte for
//! byte. That struct has already been wrong once, overflowing a stack buffer and
//! segfaulting release builds (see `sys::RusageInfoV4`); having exactly one definition of
//! it is the point.
//!
//! Only `sys` is exported. The sandbox lifecycle stays behind the CLI, which is a
//! deliberate boundary: a caller that wants to *run* something goes through the binary,
//! whose double-fork keeps sandboxes alive independently of whoever started them.

pub mod sys;
