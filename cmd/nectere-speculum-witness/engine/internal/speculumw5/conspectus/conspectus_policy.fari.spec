generator span_offsets
    kind int_range
    output Int64
    min_int -1
    max_int 105
end

property span_bounds_invariant
    forall off: Int64 from span_offsets
    invariant spec_span_invariant(off) == true
    max_cases 32
    shrink_max_steps 4
end

scenario conspectus_policy_boundary_checks
    entry spec_changed_range_case
    seed 42
    event at 0ms call 1
    assert diff_same spec_changed_range_case(0) == -1
    assert diff_mid spec_changed_range_case(1) == 3001
    assert diff_insert spec_changed_range_case(2) == 2004
    assert span_neg_off spec_span_valid(-1, 5, 100) == false
    assert span_zero_len spec_span_valid(0, 0, 100) == false
    assert span_exact_max spec_span_valid(95, 5, 100) == true
    assert span_overflow spec_span_valid(96, 5, 100) == false
    assert chain_ok spec_chain_ok(1, 2, false) == true
    assert chain_bad_seq spec_chain_ok(2, 2, false) == false
    assert chain_broken spec_chain_ok(1, 2, true) == false
    assert scope_owned spec_pair_scope_is(true, false, "") == true
    assert scope_read_wins spec_pair_scope_is(true, true, "read_path_mutated") == true
    assert scope_outside spec_pair_scope_is(false, false, "out_of_scope_modify") == true
    assert inspect_ro spec_route_inspect_submit(false) == true
    assert inspect_submit_rejected spec_route_inspect_submit(true) == false
end
