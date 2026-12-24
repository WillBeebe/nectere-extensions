generator json_depths
    kind int_range
    output Int64
    min_int -1
    max_int 68
end

generator hex_lens
    kind int_range
    output Int64
    min_int -2
    max_int 68
end

property json_depth_cap_64
    forall d: Int64 from json_depths
    invariant spec_depth_invariant(d) == true
    max_cases 32
    shrink_max_steps 4
end

property hex_len_bounds_exact
    forall n: Int64 from hex_lens
    invariant spec_hex_len_invariant(n) == true
    max_cases 32
    shrink_max_steps 4
end

scenario files_policy_boundary_checks
    entry spec_is_hex64_valid
    seed 42
    event at 0ms call "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    assert hex64_ok is_lower_hex64("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false, false, true) == true
    assert hex64_upper is_lower_hex64("0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef", false, false, true) == false
    assert hex64_short is_lower_hex64("0123", false, false, true) == false
    assert hex64_over is_lower_hex64("", false, true, true) == false
    assert rel_ok is_strict_local_rel("sub/file.bin", false, false, true, true, false) == true
    assert rel_dot is_strict_local_rel(".", false, false, true, true, false) == false
    assert rel_parent is_strict_local_rel("../x", false, false, true, false, true) == false
    assert rel_empty is_strict_local_rel("", true, false, true, false, false) == false
    assert size_zero spec_size_ok(0, 65536) == false
    assert size_ok spec_size_ok(65536, 65536) == true
    assert size_cap1 spec_size_ok(65537, 65536) == false
    assert json_ok spec_strict_json_depth_ok(64, false, false, false) == true
    assert json_deep spec_strict_json_depth_ok(65, false, false, false) == false
    assert json_dup spec_strict_json_depth_ok(1, false, false, true) == false
    assert json_null spec_strict_json_depth_ok(1, false, true, false) == false
    assert lines_empty spec_count_lines_val("", true) == 0
    assert lines_one spec_count_lines_val("abc\n", true) == 1
    assert lines_two spec_count_lines_val("a\nb", true) == 2
    assert lines_bad_utf8 spec_count_lines_val("", false) == -1
    assert action_ok spec_peek_action_is("  VERIFY_Checkpoint ", false, true, "verify_checkpoint") == true
    assert action_utf8 spec_peek_action_is("  Café ", false, true, "café") == true
    assert action_toolong spec_peek_action_is("", true, true, "__ERR__") == true
    assert chunk_eq spec_chunk_diff_case(0) == -1
    assert chunk_diff spec_chunk_diff_case(1) == 12
    assert chunk_len spec_chunk_diff_case(2) == 12
end
