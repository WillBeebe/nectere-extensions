generator byte_sizes
    kind int_range
    output Int64
    min_int 0
    max_int 110
end

property content_byte_bounds_exact
    forall n: Int64 from byte_sizes
    invariant spec_assert_bounds(n) == true
    max_cases 32
    shrink_max_steps 4
end

scenario speculum_core_boundary_checks
    entry spec_assert_bounds
    seed 42
    event at 0ms call 10
    assert route_checks spec_route_mode_is("", 1, false, false, "artifact_checks") == true
    assert route_checkpoint spec_route_mode_is("inspect_checkpoint", 0, false, false, "checkpoint") == true
    assert route_validate_ro spec_route_mode_is("validate_policy", 0, false, false, "validate_policy") == true
    assert route_validate_sr spec_route_mode_is("validate_policy", 0, true, true, "validate_policy") == false
    assert route_verify spec_route_mode_is("verify_reproduction", 0, false, false, "verify") == true
    assert pre_challenge_files spec_precheck_ok(true, true, true, false, false) == true
    assert pre_challenge_noreq spec_precheck_ok(true, false, true, false, false) == false
    assert pre_challenge_shared spec_precheck_ok(true, true, false, true, true) == false
    assert pre_shared_only spec_precheck_ok(false, true, false, true, true) == true
    assert pre_shared_combo spec_precheck_ok(false, true, false, false, true) == false
    assert tally_req_fail spec_tally_dissent(true, false) == true
    assert tally_opt_fail spec_tally_dissent(false, false) == false
    assert tally_chunk_merge spec_tally_chunk_merge() == true
    assert dedup_three spec_dedup_count() == 3
end
