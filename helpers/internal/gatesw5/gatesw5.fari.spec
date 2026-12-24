generator byte_len_range
    kind int_range
    output Int64
    min_int 0
    max_int 150
end

property content_length_bounds_invariant
    forall n: Int64 from byte_len_range
    invariant spec_content_and_truncate_bounds(n)
    max_cases 24
    shrink_max_steps 4
end

scenario gatesw5_boundary_checks
    entry spec_hex_and_artifact_bounds
    seed 42
    event at 0ms call spec_hex_and_artifact_bounds()
    assert hex_art spec_hex_and_artifact_bounds() == true
    assert trunc_zero spec_content_and_truncate_bounds(0) == true
    assert trunc_min spec_content_and_truncate_bounds(4) == true
    assert trunc_ok spec_content_and_truncate_bounds(50) == true
    assert trunc_max spec_content_and_truncate_bounds(101) == true
    assert pacer_aimd spec_pacer_aimd_bounds() == true
    assert fides_pins_pol spec_fides_pin_and_policy_bounds() == true
    assert cov_sel fides_coverage_rank("selected", false, false, true) == 1
    assert cov_att fides_coverage_rank("attested", false, false, true) == 3
    assert cov_bad fides_coverage_rank("", false, true, true) == 0
end
