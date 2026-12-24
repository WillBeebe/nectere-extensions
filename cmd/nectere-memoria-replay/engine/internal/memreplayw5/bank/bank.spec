generator g_sym
  kind int_range
  min_int 0
  max_int 2
end

generator g_sym_wide
  kind int_range
  min_int -2
  max_int 5
end

generator g_room
  kind int_range
  min_int 0
  max_int 31
end

property prop_collective_address_bounds
  forall a: Int64 from g_sym
  forall b: Int64 from g_sym
  forall k: Int64 from g_sym
  invariant spec_address_in_range(a, b, k)
end

property prop_collective_address_reject_invalid
  forall a: Int64 from g_sym_wide
  forall k: Int64 from g_sym_wide
  invariant spec_address_invalid_rejects(a, k)
end

property prop_collective_learn_cap_12
  forall a: Int64 from g_sym
  forall b: Int64 from g_sym
  forall k: Int64 from g_sym
  invariant spec_learn_cap_12(a, b, k)
end

property prop_vote_address_bounds
  forall room: Int64 from g_room
  invariant spec_vote_room_pair(room)
end

scenario scen_boundaries
  assert "history_min_len" spec_history_ok("AA", false, 0, 0)
  assert "history_max_len" spec_history_ok("ABCABC", false, 1, 2)
  assert "history_too_short" spec_history_err("A", false)
  assert "history_too_long_flag" spec_history_err("AA", true)
  assert "history_invalid_char" spec_history_err("AX", false)
  assert "token_valid" spec_token_bounds() == true
  assert "hex64_valid" spec_hex64_bounds() == true
  assert "vote_address_oob" spec_vote_room_oob(32) == true
  assert "vote_add_cap" spec_vote_cap_exceeded() == true
end
