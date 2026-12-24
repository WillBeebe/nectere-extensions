generator g_wdelta
  kind int_range
  min_int 1
  max_int 20
end

generator g_room
  kind int_range
  min_int 0
  max_int 31
end

property prop_transition_delta
  forall d: Int64 from g_wdelta
  invariant spec_transition_ok(d)
end

property prop_handoff_rejects_paired_room
  forall r: Int64 from g_room
  invariant spec_handoff_swap_rejected(r)
end

scenario scen_policy_contracts
  assert "cas_checks" spec_cas_prev_ok() == true
  assert "route_matrix" spec_route_matrix() == true
  assert "artifact_guards" spec_artifact_guards() == true
  assert "packet_batch_and_verdict" spec_packet_and_handoff_batch() == true
end
