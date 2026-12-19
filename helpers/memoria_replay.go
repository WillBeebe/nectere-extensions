package helpers

import (
	memoriaengine "github.com/WillBeebe/nectere-extensions/cmd/nectere-memoria-replay/engine"
)

const (
	// MemoriaCollectiveSchema matches catena/memoria/memory.cjs
	// ('tell-abc-v1-' + sha256(shared.fari)).
	MemoriaCollectiveSchema = memoriaengine.MemoriaCollectiveSchema
	// MemoriaVoteSnapshotKind matches catena/memoria/handoff/reader.cjs.
	MemoriaVoteSnapshotKind = memoriaengine.MemoriaVoteSnapshotKind
	// MemoriaMethodDomain identifies deterministic Memoria replay verdicts.
	MemoriaMethodDomain = memoriaengine.MemoriaMethodDomain
	// MemoriaOutputSlot is the default MCP artifact slot for witness verification.
	MemoriaOutputSlot = memoriaengine.MemoriaOutputSlot

	// MemoriaCells is the fixed 3x3x3 collective bank cell count (shared.fari).
	MemoriaCells = memoriaengine.MemoriaCells
	// MemoriaObsPerWriter is the fixed batch size per contributor (shared.fari).
	MemoriaObsPerWriter = memoriaengine.MemoriaObsPerWriter
	// MemoriaMaxWriters is the maximum contributor capacity (shared.fari).
	MemoriaMaxWriters = memoriaengine.MemoriaMaxWriters
	// MemoriaMaxCellCount is the maximum total count bound (shared.fari & policy.fari).
	MemoriaMaxCellCount = memoriaengine.MemoriaMaxCellCount

	// MemoriaVoteRooms is the fixed panel room count (handoff/reader.cjs).
	MemoriaVoteRooms = memoriaengine.MemoriaVoteRooms
	// MemoriaVoteCells is 32 rooms * 9 two-symbol suffixes (handoff/votes.fari).
	MemoriaVoteCells = memoriaengine.MemoriaVoteCells
	// MemoriaVoteMaxSupport is the per-cell support cap (handoff/votes.fari).
	MemoriaVoteMaxSupport = memoriaengine.MemoriaVoteMaxSupport
	// MemoriaFrozenStudentTemp is the frozen validation temperature T=8 (handoff/protocol.md).
	MemoriaFrozenStudentTemp = memoriaengine.MemoriaFrozenStudentTemp
)

type (
	MemoriaNullableString     = memoriaengine.MemoriaNullableString
	MemoriaCollectiveBank     = memoriaengine.MemoriaCollectiveBank
	MemoriaCollectiveQuery    = memoriaengine.MemoriaCollectiveQuery
	MemoriaVoteBank           = memoriaengine.MemoriaVoteBank
	MemoriaHandoffRead        = memoriaengine.MemoriaHandoffRead
	MemoriaVoteSnapshotInfo   = memoriaengine.MemoriaVoteSnapshotInfo
	MemoriaCheckSpec          = memoriaengine.MemoriaCheckSpec
	MemoriaCheckResult        = memoriaengine.MemoriaCheckResult
	MemoriaWitnessResult      = memoriaengine.MemoriaWitnessResult
	MemoriaWriterPacket       = memoriaengine.MemoriaWriterPacket
	MemoriaHandoffQuery       = memoriaengine.MemoriaHandoffQuery
	MemoriaReplayPayload      = memoriaengine.MemoriaReplayPayload
	MemoriaPoolResult         = memoriaengine.MemoriaPoolResult
	MemoriaPrecisionResult    = memoriaengine.MemoriaPrecisionResult
	MemoriaHandoffQueryResult = memoriaengine.MemoriaHandoffQueryResult
	MemoriaHandoffResult      = memoriaengine.MemoriaHandoffResult
	MemoriaReplayResult       = memoriaengine.MemoriaReplayResult
	MemoriaReplayEngine       = memoriaengine.MemoriaReplayEngine
)

var (
	NewMemoriaReplayEngine     = memoriaengine.NewMemoriaReplayEngine
	NewMemoriaCollectiveBank   = memoriaengine.NewMemoriaCollectiveBank
	NewMemoriaVoteBank         = memoriaengine.NewMemoriaVoteBank
	MemoriaSymbolValid         = memoriaengine.MemoriaSymbolValid
	MemoriaCollectiveAddress   = memoriaengine.MemoriaCollectiveAddress
	MemoriaParseHistoryContext = memoriaengine.MemoriaParseHistoryContext
	MemoriaPrecisionRate       = memoriaengine.MemoriaPrecisionRate
	MemoriaPrecisionPlaces     = memoriaengine.MemoriaPrecisionPlaces
	MemoriaFormatPercentages   = memoriaengine.MemoriaFormatPercentages
	MemoriaFormatPrompt        = memoriaengine.MemoriaFormatPrompt
	MemoriaVoteAddress         = memoriaengine.MemoriaVoteAddress
	MemoriaProposal            = memoriaengine.MemoriaProposal
	MemoriaMarshalPoolSnapshot = memoriaengine.MemoriaMarshalPoolSnapshot
	MemoriaMarshalVoteSnapshot = memoriaengine.MemoriaMarshalVoteSnapshot
	MemoriaParseVoteSnapshot   = memoriaengine.MemoriaParseVoteSnapshot
)
