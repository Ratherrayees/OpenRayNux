// Modified by OpenRayNux contributors.
//! Resource enforcement: cgroup v2 semantics, each control tested separately.
//!
//! # This suite reports rather than skips
//!
//! The Phase 4b host does not delegate cgroup controllers, so these tests cannot
//! prove enforcement here. Rather than skipping — which teaches nothing and reports
//! nothing — each test reads [`enforcement_environment`] and *asserts the honest
//! answer*: that enforcement is `NOT_PROVEN` on this host, and that a capability
//! requiring a ceiling is **refused** rather than run unbounded.
//!
//! When the suite runs in a delegated environment (a container with the cgroup
//! filesystem mounted read-write, which this project verifies works — see
//! `scripts/run-resource-tests.sh`), the same tests prove the semantics instead. No
//! test needs editing to move from one to the other; only the host changes.
//!
//! # What each control actually does
//!
//! | Control | Failure mode |
//! |---|---|
//! | `memory.max` | an allocation past the ceiling fails, or the kernel kills the process |
//! | `memory.swap.max` | a memory ceiling cannot be evaded by swapping |
//! | `pids.max` | `fork` returns `EAGAIN` |
//! | `cpu.max` | the process is throttled, not killed |
//! | `cgroup.kill` | every member is terminated, including one forked during the kill |
//!
//! Distinct failure modes, tested separately, because a bundled "resources" knob
//! would let a caller ask for memory and silently receive throttling.

use orxnud_platform_sandbox::SandboxRunner;
use orxnud_platform_sandbox::cgroup::{
    CgroupV2, ResourceControl, ResourceMiss, enforcement_environment,
};

mod support;

use support::coverage;

#[test]
fn the_environment_is_reported_explicitly() {
    // Always runs, on any host. A reviewer reading CI output sees the standing of
    // every claim in this file without having to infer it.
    let env = enforcement_environment();
    println!("resource enforcement: {}", env.describe());
    if !env.can_enforce() {
        println!(
            "  -> memory/pids/cpu enforcement is NOT_PROVEN here; run \
             scripts/run-resource-tests.sh in a delegated environment"
        );
    }
}

#[test]
fn requesting_a_memory_ceiling_either_enforces_it_or_refuses() {
    let env = enforcement_environment();
    let cg = CgroupV2::discover();

    let created = cg.create(
        "memory-test",
        &[ResourceControl::Memory {
            bytes: 32 * 1024 * 1024,
        }],
    );
    match created {
        Err(miss) => {
            // Fail-closed is the point: the caller asked for a ceiling and did not get
            // one, so it is refused. Never a cgroup without a limit.
            assert!(
                miss.controls.contains(&"memory"),
                "the refusal must name memory: {miss}"
            );
            assert!(!env.can_enforce(), "unexpected refusal on a delegated host");
        }
        Ok(cgroup) => {
            assert!(env.can_enforce());
            // A real cgroup with a real limit. The enforcement itself is proved by
            // the allocation test below when a helper is present.
            let limit = std::fs::read_to_string(cgroup.path.join("memory.max"))
                .expect("memory.max readable");
            assert_eq!(limit.trim(), (32 * 1024 * 1024).to_string());
            cgroup.remove();
        }
    }
}

#[test]
fn a_missing_control_is_refused_rather_than_partially_configured() {
    let cg = CgroupV2::discover();
    // Ask for every control. On an undelegated host this must fail, and it must fail
    // with the missing ones named rather than applying the subset that happened to
    // work — a partial limit set looks enforced and is not.
    let all = [
        ResourceControl::Memory {
            bytes: 64 * 1024 * 1024,
        },
        ResourceControl::Processes { max: 64 },
    ];
    match cg.create("partial-test", &all) {
        Err(miss) => {
            assert!(!miss.controls.is_empty());
            let availability = cg.availability;
            let expected = availability.missing(&all);
            assert_eq!(
                miss.controls, expected,
                "the refusal must name exactly the controls this host cannot enforce"
            );
        }
        Ok(cgroup) => {
            assert!(
                cg.availability
                    .supports(ResourceControl::Memory { bytes: 1 })
            );
            assert!(
                cg.availability
                    .supports(ResourceControl::Processes { max: 1 })
            );
            cgroup.remove();
        }
    }
}

#[test]
fn pids_max_and_cpu_max_are_separate_capabilities() {
    let _coverage = coverage::scope("orxnud-platform-sandbox::resources");
    // A bundled knob would let a caller ask for memory and silently get throttling.
    let cg = CgroupV2::discover();
    let Ok(cgroup) = cg.create("separate-test", &[ResourceControl::Processes { max: 32 }]) else {
        coverage::reduced(
            "orxnud-platform-sandbox::resources::pids_max_and_cpu_max_are_separate_capabilities",
            "host has no creatable cgroup base; PID/CPU separation was not exercised",
        );
        return;
    };
    let pids = std::fs::read_to_string(cgroup.path.join("pids.max")).expect("pids.max");
    assert_eq!(pids.trim(), "32");
    // cpu.max must be untouched: asking for a PID ceiling says nothing about CPU.
    assert!(
        !cgroup.path.join("cpu.max").exists()
            || std::fs::read_to_string(cgroup.path.join("cpu.max"))
                .map(|v| v.trim().is_empty() || v.trim() == "max 100000")
                .unwrap_or(true),
        "a PID ceiling must not have written a CPU limit"
    );
    cgroup.remove();
    coverage::verified(
        "orxnud-platform-sandbox::resources::pids_max_and_cpu_max_are_separate_capabilities",
    );
}

#[test]
fn cgroup_kill_terminates_a_member_that_forked_a_descendant() {
    let _coverage = coverage::scope("orxnud-platform-sandbox::resources");
    // The property a signal cannot offer, and the reason ADR-0035 prefers a cgroup
    // for lifetime once a host delegates one.
    let cg = CgroupV2::discover();
    let Ok(cgroup) = cg.create("kill-test", &[]) else {
        // Undelegated: group kill is not available and the refusal is the correct
        // outcome rather than a silent pass.
        assert!(!cg.availability.group_kill);
        coverage::reduced(
            "orxnud-platform-sandbox::resources::cgroup_kill_terminates_a_member_that_forked_a_descendant",
            "host has no creatable cgroup base; group kill was not exercised",
        );
        return;
    };
    if !cg.availability.group_kill {
        cgroup.remove();
        coverage::reduced(
            "orxnud-platform-sandbox::resources::cgroup_kill_terminates_a_member_that_forked_a_descendant",
            "host does not delegate cgroup.kill; group kill was not exercised",
        );
        return;
    }

    // Put a live, descendant-spawning process in the cgroup. The shell records each
    // descendant pid so this test can clean up anything cgroup.kill does not reap on
    // this host; an untracked background process would be reported as a leak.
    let pid_dir = {
        let base =
            std::env::temp_dir().join(format!("orxnud-cgroup-descendants-{}", std::process::id()));
        let mut created = None;
        for attempt in 0..64u32 {
            let candidate = if attempt == 0 {
                base.clone()
            } else {
                std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
            };
            #[allow(unused_mut)] // mutated only by the cfg(unix) mode() below; unused on Windows
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(&candidate)
                            .expect("workspace metadata")
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(mode, 0o700, "temp workspace must be private: {candidate:?}");
                    }
                    created = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
            }
        }
        created.expect("could not create a unique private temp dir")
    };
    let pidfile = pid_dir.join("pids.txt");
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 300 & echo $! >> \"$1\"; sleep 300 & echo $! >> \"$1\"; sleep 300 & echo $! >> \"$1\"; wait")
        .arg("sh")
        .arg(&pidfile)
        .spawn()
        .expect("spawn");
    cgroup.adopt(child.id()).expect("adopt");
    std::thread::sleep(std::time::Duration::from_millis(300));
    let before = cgroup.member_count();
    assert!(before >= 1, "the cgroup should hold members");

    cgroup.kill_all().expect("cgroup.kill");
    std::thread::sleep(std::time::Duration::from_millis(500));

    assert_eq!(
        cgroup.member_count(),
        0,
        "cgroup.kill must terminate every member, descendants included"
    );
    let _ = child.wait();
    // Explicitly terminate any descendant that outlived the cgroup kill, so the test
    // never leaves a child process behind on the host.
    if let Ok(contents) = std::fs::read_to_string(&pidfile) {
        for pid in contents.split_whitespace() {
            let _ = std::process::Command::new("/bin/kill")
                .arg("-9")
                .arg(pid)
                .status();
        }
    }
    let _ = std::fs::remove_file(&pidfile);
    let _ = std::fs::remove_dir(&pid_dir);
    cgroup.remove();
    coverage::verified(
        "orxnud-platform-sandbox::resources::cgroup_kill_terminates_a_member_that_forked_a_descendant",
    );
}

#[test]
fn a_capability_requiring_ceilings_is_refused_on_an_undelegated_host() {
    // The security-relevant assertion, and the one that holds on *every* host.
    let env = enforcement_environment();
    let cg = CgroupV2::discover();
    let miss: Result<CgroupV2, ResourceMiss> = cg.create(
        "required-test",
        &[ResourceControl::Memory {
            bytes: 32 * 1024 * 1024,
        }],
    );

    if env.can_enforce() {
        assert!(miss.is_ok(), "a delegated host must satisfy the request");
    } else {
        let miss = miss.expect_err("an undelegated host must refuse a required ceiling");
        assert!(miss.controls.contains(&"memory"));
        println!("  refused as required: memory ceiling -> {}", miss.reason);
    }
}

#[test]
fn an_execution_lands_in_a_dedicated_child_cgroup() {
    let _coverage = coverage::scope("orxnud-platform-sandbox::resources");
    // The safety property behind "falls back to the hierarchy root".
    //
    // The phrase is only safe because the base is a *parent*: limits are written to a
    // child, and only processes adopted into that child are affected. Writing
    // `memory.max` or `pids.max` on the shared base would throttle or kill unrelated
    // processes OpenRayNux does not own, so this asserts the structure rather than
    // trusting the wording.
    let cg = CgroupV2::discover();
    let Ok(handle) = cg.create("dedicated-child-test", &[]) else {
        // No delegation here, so no cgroup exists and nothing could be misplaced.
        coverage::reduced(
            "orxnud-platform-sandbox::resources::an_execution_lands_in_a_dedicated_child_cgroup",
            "host has no creatable cgroup base; child-cgroup placement was not exercised",
        );
        return;
    };
    assert!(
        handle.is_dedicated_child(),
        "the execution cgroup must be strictly below its base, got {:?} under {:?}",
        handle.path,
        handle.base
    );
    assert_ne!(
        handle.path, handle.base,
        "an execution must never be placed directly into the shared base"
    );
    // And the controls, when written, go to the child.
    if cg.availability.memory {
        let limit = std::fs::read_to_string(handle.path.join("memory.max")).unwrap_or_default();
        assert!(
            limit.trim().is_empty() || limit.trim() == "max",
            "a fresh dedicated child must not inherit a limit; got {limit:?}"
        );
        assert!(
            !handle.base.join("memory.max").exists()
                || std::fs::read_to_string(handle.base.join("memory.max"))
                    .map(|v| v.trim() == "max" || v.trim().is_empty())
                    .unwrap_or(true),
            "the shared base must not have been given a memory limit"
        );
    }
    handle.remove();
    coverage::verified(
        "orxnud-platform-sandbox::resources::an_execution_lands_in_a_dedicated_child_cgroup",
    );
}

/// Whether bubblewrap is on `PATH`.
fn which_bwrap() -> bool {
    std::process::Command::new("bwrap")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Guards the fixture: a suite that cannot see the environment would pass vacuously.
#[test]
fn the_cgroup_probe_reports_something_either_way() {
    let _coverage = coverage::scope("orxnud-platform-sandbox::resources");
    let a = CgroupV2::discover().availability;
    // On Linux the probe either creates a cgroup or reports it cannot. Both are real
    // answers; a panic here would be the failure. Discovery must also be stable: a
    // probe that answers differently on a second call cannot be evidence.
    let again = CgroupV2::discover().availability;
    assert_eq!(
        a, again,
        "the cgroup probe must give the same answer on a second call"
    );
    let env = enforcement_environment();
    assert_eq!(env.can_enforce(), a.memory && a.processes && a.cpu);
    coverage::verified(
        "orxnud-platform-sandbox::resources::the_cgroup_probe_reports_something_either_way",
    );
}

/// The runner's own resource reporting, so a caller can see what was not enforced.
#[test]
fn the_sandbox_runner_reports_resource_availability() {
    let runner = orxnud_platform_sandbox::linux::BwrapRunner::new();
    let have = runner.available_guarantees();
    println!(
        "sandbox guarantees: visibility={} tree_lifetime={} resources={}",
        have.visibility, have.tree_lifetime, have.resources
    );
    // bwrap is installed on the development host but not in the resource-test
    // container, and that is an environment fact rather than a defect. Asserted
    // conditionally: a suite that fails because the *runner image* lacks a package
    // reports the wrong problem.
    if which_bwrap() {
        assert!(
            have.visibility,
            "bwrap is installed, so the probe must find it"
        );
    } else {
        assert!(
            !have.visibility,
            "without bwrap the probe must not claim visibility"
        );
        println!("  bwrap absent in this environment; visibility reported as unavailable");
    }
    // The runner's claim must match what the hierarchy actually permits.
    //
    // This previously asserted `!have.resources` because the runner did not enforce
    // anything yet. It now owns a dedicated cgroup (V-46), so the assertion is against
    // ground truth rather than a hardcoded value: claiming enforcement the host cannot
    // provide would be the defect, and so would denying it when it can.
    let av = CgroupV2::discover().availability;
    // Resource enforcement also requires a usable sandbox: the runner creates the
    // cgroup inside a sandboxed execution, so a host with delegation but no bwrap
    // cannot enforce anything through this runner. The previous assertion omitted
    // `have.visibility`, which made the resource-test container fail on a true fact.
    assert_eq!(
        have.resources,
        have.visibility && (av.memory || av.processes || av.cpu),
        "the runner must report exactly the resource enforcement it can apply"
    );
    println!(
        "  runner applies resources: {} | host can enforce: {}",
        have.resources,
        enforcement_environment().can_enforce()
    );
}
