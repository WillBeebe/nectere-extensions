package verifier

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/concordia"
	"github.com/WillBeebe/nectere/sdk/exthelper"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Replay digests pinned identically to nectere/internal/swarm/aggregation_provider_test.go.
const (
	pinnedAggregationPolicy = "73abba055da798ecea8e8a18b7b764aef324d3e17c91eb9ed99d0d7598fed12a"
	pinnedAggregationMethod = "23f5f2bfb3c59eb6312586770a648821fa66039a44c22c093d25d751dd4f7494"
	pinnedAggregationTerms  = "8ecff347aed5db51290ecb0619905835627ab978ae3fd6847a52094afe2d952c"
	pinnedAggregationReport = "d7d6e83039b1859936e47e3d9f538a6cb417174206eaaea9ef0878e7e064374d"
)

type concordiaFixture struct {
	study     concordia.StudyDefinition
	keys      concordia.Keyring
	summaries []concordia.LabSummary
	pin       string
	empty     []byte
	input     []byte
	partial   []byte
	tampered  []byte
	rekeyed   []byte
}

func makeConcordiaFixture(t *testing.T) concordiaFixture {
	t.Helper()
	study := concordia.StudyDefinition{
		Schema:           concordia.StudySchema,
		StudyID:          "swarm-study",
		MetricName:       "latency",
		ValueColumn:      "value",
		DecimalPlaces:    2,
		Unit:             "ms",
		MinSamplesPerLab: 1,
		MinLabs:          2,
	}
	definition, err := study.Digest()
	check(t, err == nil, "study digest: %v", err)

	keys := concordia.Keyring{Schema: concordia.KeyringSchema}
	var summaries []concordia.LabSummary
	for i, id := range []string{"lab-a", "lab-b"} {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(i + 1)
		private := ed25519.NewKeyFromSeed(seed)
		public := private.Public().(ed25519.PublicKey)
		keys.Labs = append(keys.Labs, concordia.PinnedLabKey{
			LabID:     id,
			KeyID:     concordia.PublicKeyID(public),
			PublicKey: base64.StdEncoding.EncodeToString(public),
		})
		s := concordia.LabSummary{
			Schema:           concordia.SummarySchema,
			StudyID:          study.StudyID,
			DefinitionDigest: definition,
			LabID:            id,
			Count:            int64(i + 1),
			SumScaled:        int64((i + 1) * 200),
			DecimalPlaces:    2,
			CreatedAt:        "2026-12-13T12:00:00Z",
		}
		check(t, s.Sign(private) == nil, "sign summary %s", id)
		summaries = append(summaries, s)
	}
	encode := func(k concordia.Keyring, rows []concordia.LabSummary) []byte {
		t.Helper()
		return must[[]byte](t)(json.Marshal(map[string]any{
			"schema":    ConcordiaInputSchema,
			"study":     study,
			"keyring":   k,
			"summaries": rows,
		}))
	}

	empty := encode(keys, []concordia.LabSummary{})
	pin, err := ConcordiaPolicyDigest(empty)
	check(t, err == nil, "policy digest: %v", err)

	tampered := slices.Clone(summaries)
	tampered[0].SumScaled++

	otherSeed := make([]byte, ed25519.SeedSize)
	otherSeed[0] = 3
	otherPub := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)
	otherKeys := keys
	otherKeys.Labs = append(slices.Clone(keys.Labs), concordia.PinnedLabKey{
		LabID:     "lab-c",
		KeyID:     concordia.PublicKeyID(otherPub),
		PublicKey: base64.StdEncoding.EncodeToString(otherPub),
	})

	return concordiaFixture{
		study:     study,
		keys:      keys,
		summaries: summaries,
		pin:       pin,
		empty:     empty,
		input:     encode(keys, summaries),
		partial:   encode(keys, summaries[:1]),
		tampered:  encode(keys, tampered),
		rekeyed:   encode(otherKeys, summaries),
	}
}

func TestConcordiaVerifier_PinnedFixtureParity(t *testing.T) {
	fx := makeConcordiaFixture(t)
	check(t, fx.pin == pinnedAggregationPolicy, "policy digest = %s want %s", fx.pin, pinnedAggregationPolicy)
	methodHash := nex.Hash([2]string{ConcordiaMethodDomain, fx.pin})
	check(t, methodHash == pinnedAggregationMethod, "method hash = %s want %s", methodHash, pinnedAggregationMethod)
	termsHash := nex.Hash([4]string{"nex/required-method/v1", nex.Hash("Require the signed study result"), pinnedAggregationMethod, ConcordiaAggregationSlot})
	check(t, termsHash == pinnedAggregationTerms, "acceptance hash = %s want %s", termsHash, pinnedAggregationTerms)

	eng := NewConcordiaVerifierEngine()
	check(t, eng.Name() == "concordia-aggregation-verifier", "agent name = %q", eng.Name())

	// 1. validate_policy on empty summaries computes pinnedAggregationPolicy and marks partial=true.
	valResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{
			Action: "validate_policy",
			Input:  json.RawMessage(fx.empty),
		}),
	})
	valRes := valResp.Data.(ConcordiaVerifyResult)
	check(t, valResp.Action == "validate_policy" && valRes.Passed && !valRes.Dissent && valRes.Partial, "validate_policy empty: %+v", valRes)
	check(t, valRes.PolicySHA256 == pinnedAggregationPolicy, "validate_policy pin = %s want %s", valRes.PolicySHA256, pinnedAggregationPolicy)
	check(t, valRes.MethodDomain == ConcordiaMethodDomain, "method domain = %q", valRes.MethodDomain)

	var partialReport map[string]json.RawMessage
	check(t, json.Unmarshal(valRes.ReportJSON, &partialReport) == nil, "unmarshal partial report")
	var statusStr string
	check(t, json.Unmarshal(partialReport["status"], &statusStr) == nil && statusStr == "attention", "partial status = %q", statusStr)
	var partialResult map[string]json.RawMessage
	check(t, json.Unmarshal(partialReport["result"], &partialResult) == nil, "unmarshal partial result")
	_, hasAgg := partialResult["aggregate"]
	check(t, !hasAgg, "partial report must omit aggregate")

	// Keyring order invariance and policy sensitivity checks.
	revKeys := fx.keys
	revKeys.Labs = slices.Clone(fx.keys.Labs)
	slices.Reverse(revKeys.Labs)
	revInput := must[[]byte](t)(json.Marshal(map[string]any{
		"schema": ConcordiaInputSchema, "study": fx.study, "keyring": revKeys, "summaries": fx.summaries, "min_labs": 1,
	}))
	revPin, err := ConcordiaPolicyDigest(revInput)
	check(t, err == nil && revPin == pinnedAggregationPolicy, "reversed keyring / lower floor changed policy: %s err=%v", revPin, err)

	higherFloor := must[[]byte](t)(json.Marshal(map[string]any{
		"schema": ConcordiaInputSchema, "study": fx.study, "keyring": fx.keys, "summaries": []concordia.LabSummary{}, "min_labs": 3,
	}))
	higherPin, err := ConcordiaPolicyDigest(higherFloor)
	check(t, err == nil && higherPin != pinnedAggregationPolicy, "higher min_labs did not change policy")

	moreSamples := must[[]byte](t)(json.Marshal(map[string]any{
		"schema": ConcordiaInputSchema, "study": fx.study, "keyring": fx.keys, "summaries": []concordia.LabSummary{}, "min_samples_per_lab": 2,
	}))
	samplesPin, err := ConcordiaPolicyDigest(moreSamples)
	check(t, err == nil && samplesPin != pinnedAggregationPolicy, "higher min_samples_per_lab did not change policy")

	changedStudy := fx.study
	changedStudy.Title = "changed"
	changedStudyInput := must[[]byte](t)(json.Marshal(map[string]any{
		"schema": ConcordiaInputSchema, "study": changedStudy, "keyring": fx.keys, "summaries": []concordia.LabSummary{},
	}))
	changedStudyPin, err := ConcordiaPolicyDigest(changedStudyInput)
	check(t, err == nil && changedStudyPin != pinnedAggregationPolicy, "changed study title did not change policy")

	// 2. Direct ConcordiaVerified and repeated evaluate turns produce exact pinnedAggregationReport bytes.
	directBytes, err := ConcordiaVerified(fx.input, pinnedAggregationPolicy)
	check(t, err == nil, "ConcordiaVerified: %v", err)
	check(t, sha256Hex(directBytes) == pinnedAggregationReport, "direct report sha256 = %s want %s", sha256Hex(directBytes), pinnedAggregationReport)

	for i := range 3 {
		evalResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, ConcordiaVerifierPayload{
				Action:       "evaluate",
				PolicySHA256: pinnedAggregationPolicy,
				Input:        json.RawMessage(fx.input),
			}),
		})
		res := evalResp.Data.(ConcordiaVerifyResult)
		check(t, evalResp.Action == "evaluate" && res.Passed && !res.Dissent && !res.Partial, "evaluate[%d]: %+v", i, res)
		check(t, res.PolicySHA256 == pinnedAggregationPolicy, "evaluate[%d] policy = %s", i, res.PolicySHA256)
		check(t, res.ReportSHA256 == pinnedAggregationReport, "evaluate[%d] report sha256 = %s want %s", i, res.ReportSHA256, pinnedAggregationReport)
		check(t, bytes.Equal(res.ReportJSON, directBytes), "evaluate[%d] ReportJSON differs from direct bytes", i)
		decodedB64, decErr := base64.StdEncoding.DecodeString(res.ReportBase64)
		check(t, decErr == nil && bytes.Equal(decodedB64, directBytes), "evaluate[%d] ReportBase64 differs from direct bytes", i)
	}

	// 3. revalidate accepts exact bytes via inline JSON, base64, and digest-only mode.
	for _, tc := range []struct {
		name    string
		payload ConcordiaVerifierPayload
	}{
		{"inline_output", ConcordiaVerifierPayload{
			Action: "revalidate", PolicySHA256: pinnedAggregationPolicy,
			Input: json.RawMessage(fx.input), ExpectedOutput: json.RawMessage(directBytes),
			ExpectedProofSHA256: sha256Hex(fx.input), ExpectedOutputSHA256: pinnedAggregationReport,
		}},
		{"base64_output", ConcordiaVerifierPayload{
			Action: "revalidate", PolicySHA256: pinnedAggregationPolicy,
			InputBase64:          base64.StdEncoding.EncodeToString(fx.input),
			ExpectedOutputBase64: base64.StdEncoding.EncodeToString(directBytes),
		}},
		{"digest_only", ConcordiaVerifierPayload{
			Action: "revalidate", PolicySHA256: pinnedAggregationPolicy,
			Input: json.RawMessage(fx.input), ExpectedOutputSHA256: pinnedAggregationReport,
		}},
	} {
		t.Run("revalidate_"+tc.name, func(t *testing.T) {
			resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{Payload: mustJSON(t, tc.payload)})
			res := resp.Data.(ConcordiaVerifyResult)
			check(t, resp.Action == "revalidate" && res.Passed && !res.Dissent && res.ReportSHA256 == pinnedAggregationReport, "%s: %+v", tc.name, res)
		})
	}

	// 4. Three-lab keyring with 2 reporting labs (>= min_labs=2) reports status "attention",
	// discloses missing_labs=["lab-c"], and computes count-weighted mean 8 (not unweighted 6).
	t.Run("missing_participant_disclosure_and_weighted_mean", func(t *testing.T) {
		study3 := concordia.StudyDefinition{
			Schema: concordia.StudySchema, StudyID: "test-study", MetricName: "latency",
			ValueColumn: "value", DecimalPlaces: 2, Unit: "ms", MinSamplesPerLab: 1, MinLabs: 2,
		}
		dig3 := must[string](t)(study3.Digest())
		kr3 := concordia.Keyring{Schema: concordia.KeyringSchema}
		counts := []int64{1, 3, 1}
		sums := []int64{200, 3000, 700}
		var sums3 []concordia.LabSummary
		for i, id := range []string{"lab-a", "lab-b", "lab-c"} {
			seed := make([]byte, ed25519.SeedSize)
			seed[0] = byte(i + 1)
			priv := ed25519.NewKeyFromSeed(seed)
			pub := priv.Public().(ed25519.PublicKey)
			kr3.Labs = append(kr3.Labs, concordia.PinnedLabKey{LabID: id, KeyID: concordia.PublicKeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub)})
			s := concordia.LabSummary{
				Schema: concordia.SummarySchema, StudyID: study3.StudyID, DefinitionDigest: dig3,
				LabID: id, Count: counts[i], SumScaled: sums[i], DecimalPlaces: study3.DecimalPlaces, CreatedAt: "2026-12-13T12:00:00Z",
			}
			check(t, s.Sign(priv) == nil, "sign %s", id)
			sums3 = append(sums3, s)
		}
		raw3 := must[[]byte](t)(json.Marshal(map[string]any{
			"schema": ConcordiaInputSchema, "study": study3, "keyring": kr3, "summaries": sums3[:2], "min_labs": 2,
		}))
		pin3 := must[string](t)(ConcordiaPolicyDigest(raw3))
		resp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pin3, Input: json.RawMessage(raw3)}),
		})
		res := resp.Data.(ConcordiaVerifyResult)
		var decoded struct {
			Schema string `json:"schema"`
			Status string `json:"status"`
			Result struct {
				Expected  []string                  `json:"expected_labs"`
				Received  []string                  `json:"received_labs"`
				Missing   []string                  `json:"missing_labs"`
				Aggregate concordia.AggregateResult `json:"aggregate"`
			} `json:"result"`
		}
		check(t, json.Unmarshal(res.ReportJSON, &decoded) == nil, "unmarshal 3-lab report")
		check(t, decoded.Schema == "agent-report/v1" && decoded.Status == "attention", "schema/status = %q/%q", decoded.Schema, decoded.Status)
		check(t, strings.Join(decoded.Result.Expected, ",") == "lab-a,lab-b,lab-c" &&
			strings.Join(decoded.Result.Received, ",") == "lab-a,lab-b" &&
			strings.Join(decoded.Result.Missing, ",") == "lab-c", "disclosure mismatch: %+v", decoded.Result)
		check(t, decoded.Result.Aggregate.WeightedMeanDecimal == "8" && decoded.Result.Aggregate.TotalCount == 4, "weighted mean = %s n=%d", decoded.Result.Aggregate.WeightedMeanDecimal, decoded.Result.Aggregate.TotalCount)
	})
}

func TestConcordiaVerifier_FailClosedNegativeFixtures(t *testing.T) {
	fx := makeConcordiaFixture(t)
	eng := NewConcordiaVerifierEngine()
	directBytes := must[[]byte](t)(ConcordiaVerified(fx.input, pinnedAggregationPolicy))

	// Invalid policy digests fail closed on evaluate and revalidate.
	for _, badPin := range []string{"", "not-a-digest", pinnedAggregationPolicy[:63], "A" + pinnedAggregationPolicy[1:], strings.Repeat("0", 64)} {
		_, err := ConcordiaVerified(fx.input, badPin)
		check(t, err != nil, "ConcordiaVerified accepted bad pin %q", badPin)
		_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: badPin, Input: json.RawMessage(fx.input)}),
		})
		check(t, err != nil, "evaluate accepted bad pin %q", badPin)
	}

	// Negative proof fixtures: partial, tampered, rekeyed, bit-flipped.
	flipped := bytes.Clone(fx.input)
	flipped[len(flipped)/2] ^= 1
	for name, badProof := range map[string][]byte{
		"empty":       fx.empty,
		"partial":     fx.partial,
		"tampered":    fx.tampered,
		"rekeyed":     fx.rekeyed,
		"bit_flipped": flipped,
	} {
		t.Run("reject_"+name, func(t *testing.T) {
			_, err := ConcordiaVerified(badProof, pinnedAggregationPolicy)
			check(t, err != nil, "ConcordiaVerified accepted %s", name)

			resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, ConcordiaVerifierPayload{
					Action:       "evaluate",
					PolicySHA256: pinnedAggregationPolicy,
					InputBase64:  base64.StdEncoding.EncodeToString(badProof),
				}),
			})
			check(t, err != nil && resp.Action == "reject", "evaluate accepted %s: resp=%+v err=%v", name, resp, err)
			res := resp.Data.(ConcordiaVerifyResult)
			check(t, !res.Passed && res.Dissent && len(res.ReportJSON) == 0 && res.ReportBase64 == "", "failed evaluate leaked output: %+v", res)

			_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, ConcordiaVerifierPayload{
					Action:               "revalidate",
					PolicySHA256:         pinnedAggregationPolicy,
					InputBase64:          base64.StdEncoding.EncodeToString(badProof),
					ExpectedOutputBase64: base64.StdEncoding.EncodeToString(directBytes),
				}),
			})
			check(t, err != nil, "revalidate accepted %s", name)
		})
	}

	// validate_policy must reject tampered proof and policy mismatch.
	_, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "validate_policy", Input: json.RawMessage(fx.tampered)}),
	})
	check(t, err != nil, "validate_policy accepted tampered proof")
	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "validate_policy", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.rekeyed)}),
	})
	check(t, err != nil, "validate_policy accepted rekeyed policy mismatch")

	// Strict JSON decoding negative fixtures (malformed, dup key, case-variant key, unknown field,
	// nested unknown field, null value, trailing JSON, invalid UTF-8, excess nesting, negative floors, wrong schema).
	var inputObj map[string]json.RawMessage
	check(t, json.Unmarshal(fx.input, &inputObj) == nil, "unmarshal fx.input")

	unknownTop := must[[]byte](t)(json.Marshal(map[string]any{
		"schema": ConcordiaInputSchema, "study": inputObj["study"], "keyring": inputObj["keyring"],
		"summaries": inputObj["summaries"], "operator_secret": "unexpected",
	}))
	unknownNestedStudy := must[[]byte](t)(json.Marshal(map[string]any{
		"schema":    ConcordiaInputSchema,
		"study":     json.RawMessage(`{"schema":"concordia.study/v1","study_id":"x","metric_name":"m","value_column":"v","decimal_places":0,"min_samples_per_lab":1,"min_labs":2,"extra":true}`),
		"keyring":   inputObj["keyring"],
		"summaries": []any{},
	}))
	dupKey := []byte(`{"schema":"nectere.concordia-input/v1","schema":"nectere.concordia-input/v1","study":` + string(inputObj["study"]) + `,"keyring":` + string(inputObj["keyring"]) + `,"summaries":` + string(inputObj["summaries"]) + `}`)
	upperKey := []byte(`{"Schema":"nectere.concordia-input/v1","study":` + string(inputObj["study"]) + `,"keyring":` + string(inputObj["keyring"]) + `,"summaries":` + string(inputObj["summaries"]) + `}`)
	nullField := []byte(`{"schema":"nectere.concordia-input/v1","study":` + string(inputObj["study"]) + `,"keyring":` + string(inputObj["keyring"]) + `,"summaries":` + string(inputObj["summaries"]) + `,"min_labs":null}`)
	negFloor := []byte(`{"schema":"nectere.concordia-input/v1","study":` + string(inputObj["study"]) + `,"keyring":` + string(inputObj["keyring"]) + `,"summaries":` + string(inputObj["summaries"]) + `,"min_labs":-1}`)
	wrongSchema := []byte(`{"schema":"nectere.concordia-input/v2","study":` + string(inputObj["study"]) + `,"keyring":` + string(inputObj["keyring"]) + `,"summaries":` + string(inputObj["summaries"]) + `}`)
	deepNest := []byte(strings.Repeat(`{"a":`, 66) + `1` + strings.Repeat(`}`, 66))

	for name, badJSON := range map[string][]byte{
		"malformed":            []byte(`{"schema":`),
		"duplicate_key":        dupKey,
		"non_lowercase_key":    upperKey,
		"unknown_top_field":    unknownTop,
		"unknown_nested_study": unknownNestedStudy,
		"null_value":           nullField,
		"trailing_json":        append(bytes.Clone(fx.input), []byte(` {}`)...),
		"invalid_utf8":         append([]byte{0xff, 0xfe}, fx.input...),
		"excess_nesting":       deepNest,
		"negative_floor":       negFloor,
		"wrong_schema":         wrongSchema,
		"empty_bytes":          nil,
	} {
		t.Run("strict_"+name, func(t *testing.T) {
			_, err := ConcordiaAggregate(badJSON)
			check(t, err != nil, "ConcordiaAggregate accepted %s", name)
			_, err = ConcordiaVerified(badJSON, pinnedAggregationPolicy)
			check(t, err != nil, "ConcordiaVerified accepted %s", name)
			_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
				Payload: mustJSON(t, ConcordiaVerifierPayload{
					Action:       "evaluate",
					PolicySHA256: pinnedAggregationPolicy,
					InputBase64:  base64.StdEncoding.EncodeToString(badJSON),
				}),
			})
			check(t, err != nil, "HandleTurn evaluate accepted %s", name)
		})
	}

	// Revalidate fail-closed cases: substituted output, missing output, padded proof digest mismatch.
	alteredOut := bytes.Clone(directBytes)
	alteredOut[len(alteredOut)-2] ^= 1
	resp, err := eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{
			Action:               "revalidate",
			PolicySHA256:         pinnedAggregationPolicy,
			Input:                json.RawMessage(fx.input),
			ExpectedOutputBase64: base64.StdEncoding.EncodeToString(alteredOut),
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "does not match verified aggregate"), "altered output err=%v", err)
	res := resp.Data.(ConcordiaVerifyResult)
	check(t, !res.Passed && res.Dissent && len(res.ReportJSON) == 0 && res.ReportBase64 == "", "failed revalidate leaked output: %+v", res)

	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{
			Action:       "revalidate",
			PolicySHA256: pinnedAggregationPolicy,
			Input:        json.RawMessage(fx.input),
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "missing task output"), "missing output err=%v", err)

	// Equivalent padded proof verifies on evaluate, but fails revalidate when proof hash is pinned.
	padded := append(bytes.Clone(fx.input), '\n')
	_, err = ConcordiaVerified(padded, pinnedAggregationPolicy)
	check(t, err == nil, "padded proof should verify semantically: %v", err)
	_, err = eng.HandleTurn(context.Background(), nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
		Payload: mustJSON(t, ConcordiaVerifierPayload{
			Action:               "revalidate",
			PolicySHA256:         pinnedAggregationPolicy,
			InputBase64:          base64.StdEncoding.EncodeToString(padded),
			ExpectedProofSHA256:  sha256Hex(fx.input),
			ExpectedOutputBase64: base64.StdEncoding.EncodeToString(directBytes),
		}),
	})
	check(t, err != nil && strings.Contains(err.Error(), "proof sha256 mismatch"), "padded proof mismatch err=%v", err)

	// Envelope and authority fail-closed checks.
	submitTrue := true
	for name, rawPayload := range map[string]json.RawMessage{
		"empty_object":       json.RawMessage(`{}`),
		"unknown_action":     json.RawMessage(`{"action":"bogus"}`),
		"unknown_outer_key":  json.RawMessage(`{"action":"validate_policy","bogus":1}`),
		"dup_outer_key":      json.RawMessage(`{"action":"evaluate","action":"validate_policy"}`),
		"action_and_checks":  json.RawMessage(`{"action":"evaluate","checks":[{"kind":"artifact_check","inline_content":"ok"}]}`),
		"ambiguous_input":    mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.input), InputBase64: base64.StdEncoding.EncodeToString(fx.input)}),
		"validate_w_review":  mustJSON(t, ConcordiaVerifierPayload{Action: "validate_policy", Input: json.RawMessage(fx.empty), SubmitReview: &submitTrue}),
		"missing_report_pin": mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.input), SubmitReview: &submitTrue, TaskName: "t1"}),
	} {
		t.Run("envelope_"+name, func(t *testing.T) {
			_, err := eng.HandleTurn(context.Background(), &mockSidecarClient{}, exthelper.ExecAuthEnvelope{SwarmID: "swm-c"}, exthelper.TurnRequest{
				SwarmID: "swm-c", TaskName: "t1", Payload: rawPayload,
			})
			check(t, err != nil, "envelope case %s unexpectedly succeeded", name)
		})
	}
}

func TestConcordiaVerifier_WitnessReviewFlowAndInterruption(t *testing.T) {
	fx := makeConcordiaFixture(t)
	eng := NewConcordiaVerifierEngine()
	directBytes := must[[]byte](t)(ConcordiaVerified(fx.input, pinnedAggregationPolicy))
	const reportHash = "report-hash-concordia-gen1"

	makeArtifactResp := func(raw []byte, digest string, truncated bool) *exthelper.MCPCallResult {
		if digest == "" {
			digest = sha256Hex(raw)
		}
		return &exthelper.MCPCallResult{
			StructuredContent: map[string]any{
				"content":   string(raw),
				"digest":    digest,
				"truncated": truncated,
			},
		}
	}

	// 1. Revalidate witness flow: approve, tampered (must NOT read output!), partial, rekeyed,
	// output mismatch, truncated proof, bad digest proof.
	for _, tc := range []struct {
		name           string
		proofBytes     []byte
		proofDigest    string
		proofTruncated bool
		outputBytes    []byte
		forbidOutput   bool
		wantAction     string
		wantDissent    bool
		wantCalls      int
	}{
		{"valid_approve", fx.input, "", false, directBytes, false, "approve", false, 3},
		{"tampered_dissent_no_output_read", fx.tampered, "", false, directBytes, true, "dissent", true, 2},
		{"partial_dissent_no_output_read", fx.partial, "", false, directBytes, true, "dissent", true, 2},
		{"rekeyed_dissent_no_output_read", fx.rekeyed, "", false, directBytes, true, "dissent", true, 2},
		{"substituted_output_dissent", fx.input, "", false, []byte(`{"schema":"agent-report/v1"}`), false, "dissent", true, 3},
		{"truncated_proof_dissent", fx.input, "", true, directBytes, true, "dissent", true, 2},
		{"bad_digest_proof_dissent", fx.input, strings.Repeat("a", 64), false, directBytes, true, "dissent", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						slot, _ := args["slot"].(string)
						if slot == ConcordiaAggregationSlot {
							return makeArtifactResp(tc.proofBytes, tc.proofDigest, tc.proofTruncated), nil
						}
						if slot == ConcordiaOutputSlot {
							if tc.forbidOutput {
								t.Fatalf("read output slot before proof verified in %s", tc.name)
							}
							return makeArtifactResp(tc.outputBytes, "", false), nil
						}
						t.Fatalf("unexpected slot %q", slot)
						return nil, nil
					case "nex_witness_review":
						check(t, args["swarm_id"] == "swm-conc" && args["task_name"] == "agg-task", "unexpected review target: %+v", args)
						check(t, args["expected_report_hash"] == reportHash, "expected_report_hash = %v want %s", args["expected_report_hash"], reportHash)
						check(t, args["dissent"] == tc.wantDissent, "dissent = %v want %v", args["dissent"], tc.wantDissent)
						check(t, args["park"] == true, "park flag not forwarded: %+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected MCP tool %q", tool)
						return nil, nil
					}
				},
			}
			resp := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-conc"}, exthelper.TurnRequest{
				TaskName: "agg-task",
				Park:     true,
				Payload: mustJSON(t, ConcordiaVerifierPayload{
					Action:             "revalidate",
					PolicySHA256:       pinnedAggregationPolicy,
					ExpectedReportHash: reportHash,
				}),
			})
			res := resp.Data.(ConcordiaVerifyResult)
			check(t, resp.Action == tc.wantAction && resp.MCPCalls == tc.wantCalls, "%s: resp=%+v", tc.name, resp)
			check(t, res.ReviewSubmitted && res.Dissent == tc.wantDissent && res.Passed == !tc.wantDissent, "%s: res=%+v", tc.name, res)
		})
	}

	// 2. Interruption on each side of the nex_witness_review state boundary + consistent retry recovery.
	t.Run("interruption_before_and_during_review", func(t *testing.T) {
		cancelledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		reviewCalls := 0
		preCancelCli := &mockSidecarClient{
			mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				if tool == "nex_witness_review" {
					reviewCalls++
					t.Fatal("nex_witness_review must not run when context is already cancelled")
				}
				return makeArtifactResp(fx.input, "", false), nil
			},
		}
		resp, err := eng.HandleTurn(cancelledCtx, preCancelCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-conc"}, exthelper.TurnRequest{
			TaskName: "agg-retry",
			Payload: mustJSON(t, ConcordiaVerifierPayload{
				Action:             "evaluate",
				PolicySHA256:       pinnedAggregationPolicy,
				ExpectedReportHash: reportHash,
				Input:              json.RawMessage(fx.input),
			}),
		})
		check(t, errors.Is(err, context.Canceled) && resp.Action == "review_failed" && reviewCalls == 0, "pre-cancel: resp=%+v err=%v calls=%d", resp, err, reviewCalls)
		check(t, !resp.Data.(ConcordiaVerifyResult).ReviewSubmitted, "pre-cancel must not mark ReviewSubmitted")

		// Failure during nex_witness_review RPC leaves ReviewSubmitted=false; retry yields one consistent commit.
		attempt := 0
		var assessments []string
		flakyCli := &mockSidecarClient{
			mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
				check(t, tool == "nex_witness_review" && args["expected_report_hash"] == reportHash, "unexpected call: %s %+v", tool, args)
				assessments = append(assessments, args["assessment"].(string))
				attempt++
				if attempt == 1 {
					return nil, errors.New("transient sidecar disconnect")
				}
				return &exthelper.MCPCallResult{}, nil
			},
		}
		turnReq := exthelper.TurnRequest{
			TaskName: "agg-retry",
			Payload: mustJSON(t, ConcordiaVerifierPayload{
				Action:             "evaluate",
				PolicySHA256:       pinnedAggregationPolicy,
				ExpectedReportHash: reportHash,
				Input:              json.RawMessage(fx.input),
			}),
		}
		failResp, err := eng.HandleTurn(context.Background(), flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-conc"}, turnReq)
		check(t, err != nil && failResp.Action == "review_failed" && !failResp.Data.(ConcordiaVerifyResult).ReviewSubmitted, "first attempt: resp=%+v err=%v", failResp, err)

		okResp := mustTurn(t, eng, flakyCli, exthelper.ExecAuthEnvelope{SwarmID: "swm-conc"}, turnReq)
		okRes := okResp.Data.(ConcordiaVerifyResult)
		check(t, okResp.Action == "approve" && okRes.ReviewSubmitted && okRes.ReportSHA256 == pinnedAggregationReport, "retry: resp=%+v res=%+v", okResp, okRes)
		check(t, len(assessments) == 2 && assessments[0] == assessments[1], "retry assessment drifted: %q vs %q", assessments[0], assessments[1])
	})

	// 3. Managed artifact_check contract (mirrors extcheck/cli.go and extcheck.Helper) + narrow capability checks.
	t.Run("managed_artifact_checks_and_narrow_capabilities", func(t *testing.T) {
		submitFalse := false
		probeResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: json.RawMessage(`{"checks":[{"kind":"artifact_check","inline_content":"ok","must_contain":["ok"]}],"submit_review":false}`),
		})
		check(t, probeResp.Action == "approve" && probeResp.Data.(GateWitnessResult).Passed, "extcheck CLI probe failed: %+v", probeResp)

		// Command and file_exists checks are rejected fail-closed by concordia-aggregation-verifier.
		narrowResp := mustTurn(t, eng, nil, exthelper.ExecAuthEnvelope{}, exthelper.TurnRequest{
			Payload: mustJSON(t, ConcordiaVerifierPayload{
				SubmitReview: &submitFalse,
				Checks: []GateCheckSpec{
					{Name: "cmd", Kind: "command", Argv: []string{"echo", "nope"}},
					{Name: "file", Kind: "file_exists", Path: "go.mod"},
					{Name: "art_path", Kind: "artifact_check", Path: "go.mod"},
				},
			}),
		})
		narrowRes := narrowResp.Data.(GateWitnessResult)
		check(t, narrowResp.Action == "dissent" && !narrowRes.Passed && narrowRes.ChecksFailed == 3, "narrow capabilities not enforced: %+v", narrowRes)

		// Managed MCP artifact_check match and mismatch submit expected_report_hash-bound review.
		const sample = "managed-artifact"
		sampleDigest := sha256Hex([]byte(sample))
		for _, mismatch := range []bool{false, true} {
			wantDigest := sampleDigest
			if mismatch {
				wantDigest = strings.Repeat("0", 64)
			}
			cli := &mockSidecarClient{
				mcpHandler: func(tool string, args map[string]any) (*exthelper.MCPCallResult, error) {
					switch tool {
					case "nex_artifact_read":
						return makeArtifactResp([]byte(sample), sampleDigest, false), nil
					case "nex_witness_review":
						check(t, args["expected_report_hash"] == reportHash && args["dissent"] == mismatch, "review args=%+v", args)
						return &exthelper.MCPCallResult{}, nil
					default:
						t.Fatalf("unexpected tool %q", tool)
						return nil, nil
					}
				},
			}
			r := mustTurn(t, eng, cli, exthelper.ExecAuthEnvelope{SwarmID: "swm-chk"}, exthelper.TurnRequest{
				TaskName: "chk-task",
				Payload: mustJSON(t, ConcordiaVerifierPayload{
					ExpectedReportHash: reportHash,
					Checks:             []GateCheckSpec{{Name: "digest", Kind: "artifact_check", Slot: "output", ExpectedSHA256: wantDigest}},
				}),
			})
			gr := r.Data.(GateWitnessResult)
			check(t, gr.ReviewSubmitted && gr.Dissent == mismatch, "managed check mismatch=%v: %+v", mismatch, gr)
		}
	})
}

func TestConcordiaCLI_FlagsOneshotAndNDJSON(t *testing.T) {
	fx := makeConcordiaFixture(t)
	eng := NewConcordiaVerifierEngine()

	// Exercise exthelper.RunCLI directly for --version, unknown flag, --oneshot ok/fail, and NDJSON stream.
	var out, errBuf bytes.Buffer
	code := exthelper.RunCLI("nectere-concordia", eng, []string{"--version"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 0 && strings.HasPrefix(out.String(), "nectere-concordia ") && len(strings.Fields(out.String())) == 2, "--version: code=%d out=%q err=%q", code, out.String(), errBuf.String())

	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-concordia", eng, []string{"--unsupported-nectere-flag"}, strings.NewReader(""), &out, &errBuf)
	check(t, code == 2, "unknown flag exit = %d want 2", code)

	// --oneshot bad JSON frame -> exit 1 with ok=false and zero_llm_tokens=true.
	out.Reset()
	errBuf.Reset()
	code = exthelper.RunCLI("nectere-concordia", eng, []string{"--oneshot"}, strings.NewReader("{"), &out, &errBuf)
	check(t, code == 1, "--oneshot bad frame exit = %d want 1", code)
	var badMsg exthelper.OutgoingMessage
	check(t, json.Unmarshal(out.Bytes(), &badMsg) == nil && !badMsg.OK && badMsg.ZeroLLMTokens && badMsg.Agent == "concordia-aggregation-verifier", "bad frame reply: %+v", badMsg)

	// --oneshot tampered Concordia proof -> exit 1.
	out.Reset()
	errBuf.Reset()
	tamperedTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "bad-proof", Type: "turn",
		Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.tampered)}),
	}))
	code = exthelper.RunCLI("nectere-concordia", eng, []string{"--oneshot"}, bytes.NewReader(tamperedTurn), &out, &errBuf)
	check(t, code == 1, "--oneshot tampered exit = %d want 1", code)

	// --oneshot valid evaluate -> exit 0 and exact pinnedAggregationReport digest.
	out.Reset()
	errBuf.Reset()
	goodTurn := must[[]byte](t)(json.Marshal(exthelper.IncomingMessage{
		ID: "eval-1", Type: "turn",
		Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.input)}),
	}))
	code = exthelper.RunCLI("nectere-concordia", eng, []string{"--oneshot"}, bytes.NewReader(goodTurn), &out, &errBuf)
	check(t, code == 0, "--oneshot valid evaluate exit = %d out=%s err=%s", code, out.String(), errBuf.String())
	var okEnv struct {
		ID            string                `json:"id"`
		Type          string                `json:"type"`
		OK            bool                  `json:"ok"`
		Agent         string                `json:"agent"`
		ZeroLLMTokens bool                  `json:"zero_llm_tokens"`
		Data          ConcordiaVerifyResult `json:"data"`
	}
	check(t, json.Unmarshal(out.Bytes(), &okEnv) == nil && okEnv.OK && okEnv.ZeroLLMTokens && okEnv.Agent == "concordia-aggregation-verifier", "oneshot env: %+v", okEnv)
	check(t, okEnv.Data.ReportSHA256 == pinnedAggregationReport && okEnv.Data.PolicySHA256 == pinnedAggregationPolicy, "oneshot digests: %+v", okEnv.Data)

	// Compile and run the real cmd/nectere-concordia binary over NDJSON stdio (recoverable bad frame + ping + evaluate + shutdown).
	binPath := filepath.Join(t.TempDir(), "nectere-concordia")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/nectere-concordia")
	if bOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/nectere-concordia: %v\n%s", err, bOut)
	}

	var stream bytes.Buffer
	stream.WriteString("{\n")
	enc := json.NewEncoder(&stream)
	for _, msg := range []exthelper.IncomingMessage{
		{ID: "p1", Type: "ping"},
		{ID: "e1", Type: "turn", Payload: mustJSON(t, ConcordiaVerifierPayload{Action: "evaluate", PolicySHA256: pinnedAggregationPolicy, Input: json.RawMessage(fx.input)})},
		{ID: "s1", Type: "shutdown"},
	} {
		check(t, enc.Encode(msg) == nil, "encode stream msg")
	}
	runCmd := exec.Command(binPath)
	runCmd.Stdin = &stream
	stdout, err := runCmd.Output()
	check(t, err == nil, "run nectere-concordia NDJSON: %v", err)

	scan := bufio.NewScanner(bytes.NewReader(stdout))
	wantFrames := []struct {
		id, typ string
		ok      bool
	}{
		{"", "error", false},
		{"p1", "pong", true},
		{"e1", "turn_result", true},
		{"s1", "shutdown_ack", true},
	}
	for i, w := range wantFrames {
		check(t, scan.Scan(), "missing stdout frame %d", i)
		var got exthelper.OutgoingMessage
		check(t, json.Unmarshal(scan.Bytes(), &got) == nil, "parse frame %d", i)
		check(t, got.ID == w.id && got.Type == w.typ && got.OK == w.ok && got.ZeroLLMTokens && got.Agent == "concordia-aggregation-verifier", "frame %d: got=%+v want=%+v", i, got, w)
		if w.typ == "pong" {
			check(t, got.ProtocolVersion == exthelper.ProtocolVersion, "pong protocol version = %d", got.ProtocolVersion)
		}
	}
	check(t, !scan.Scan() && scan.Err() == nil, "unexpected trailing NDJSON output")
}
