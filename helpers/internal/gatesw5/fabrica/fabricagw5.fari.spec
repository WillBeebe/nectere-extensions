generator reconc_gen
    kind int_range
    output Int64
    min_int 0
    max_int 10000
end

property policy_and_counters_invariant
    forall x: Int64 from reconc_gen
    invariant spec_policy_and_math_bounds(x)
    max_cases 24
    shrink_max_steps 4
end

scenario fabricagw5_boundary_checks
    entry spec_call_events_and_mounts_bounds
    seed 42
    event at 0ms call spec_call_events_and_mounts_bounds()
    assert pol_math spec_policy_and_math_bounds(42) == true
    assert ev_mounts spec_call_events_and_mounts_bounds() == true
    assert id_good valid_grant_id("gpt-5.4_x", false, false, true) == true
    assert id_wild valid_grant_id("gpt-*", false, false, true) == false
    assert id_oversized valid_grant_id("", false, true, true) == false
    assert pos_clean valid_posix_mount_path("/var/lib/ws", false, false, true) == true
    assert pos_root valid_posix_mount_path("/", false, false, true) == false
    assert ov_dir paths_overlap("/var/lib/ws", "/var/lib/ws/sub") == true
    assert ov_sib paths_overlap("/var/lib/ws1", "/var/lib/ws2") == false
    assert sev_crit severity_rank("critical") == 0
    assert sev_high severity_rank("high") == 1
    assert sev_warn severity_rank("warning") == 2
end
