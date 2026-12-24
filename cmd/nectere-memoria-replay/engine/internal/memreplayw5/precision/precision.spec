generator g_count
  kind int_range
  min_int 0
  max_int 6000000
end

generator g_digits
  kind int_range
  min_int 0
  max_int 5
end

property prop_precision_rate_bounds
  forall c: Int64 from g_count
  forall extra: Int64 from g_count
  forall d: Int64 from g_digits
  invariant spec_rate_in_bounds(c, extra, d)
end

property prop_ladder_places
  forall d: Int64 from g_digits
  invariant spec_ladder_digit(d)
end

scenario scen_precision_oracles
  assert "pct_rounded_0" spec_pct_match(1, 7, 0, 0, "13", "88", "0") == true
  assert "pct_rounded_5" spec_pct_match(1, 2, 0, 5, "33.33333", "66.66667", "0.00000") == true
  assert "pct_ladder_3" spec_pct_match(4000000, 4000100, 1999900, 3, "40.000", "40.001", "19.999") == true
  assert "max_bank_ties_and_12m" spec_max_bank_ties() == true
  assert "score_claim_mismatch" spec_score_claim_mismatch() == true
end
