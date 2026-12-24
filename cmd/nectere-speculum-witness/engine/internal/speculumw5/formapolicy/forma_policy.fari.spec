generator forma_sizes
    kind int_range
    output Int64
    min_int -1
    max_int 65540
end

property forma_raw_size_cap
    forall n: Int64 from forma_sizes
    invariant spec_forma_pre_ok(n) == true
    max_cases 32
    shrink_max_steps 4
end

scenario forma_policy_boundary_checks
    entry spec_forma_pre_ok
    seed 42
    event at 0ms call 65536
    assert valid_recipe spec_forma_recipe_valid("go1.26.0", false) == true
    assert empty_go spec_forma_recipe_valid("", false) == false
    assert ws_go spec_forma_recipe_valid(" go1.26.0 ", false) == false
    assert oversized_ws_go spec_forma_go_version_oversized(true) == false
    assert oversized_trimmed_go spec_forma_go_version_oversized(false) == true
    assert cgo_on spec_forma_recipe_valid("go1.26.0", true) == false
    assert size_zero spec_forma_pre_ok(0) == true
    assert size_cap spec_forma_pre_ok(65536) == true
    assert size_cap1 spec_forma_pre_ok(65537) == true
    assert post_ok spec_forma_post_ok(true, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == true
    assert post_noncanon spec_forma_post_ok(false, "", "") == false
    assert post_bad_digest spec_forma_post_ok(true, "bad", "") == false
    assert post_mismatch_digest spec_forma_post_ok(true, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "") == false
    assert post_mismatch_src spec_forma_post_ok(true, "", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == false
    assert post_nonhex_src_ignored spec_forma_post_ok(true, "", "not-hex-pin") == true
end
