package fuzz

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/omnibuf/omnibuf-crucible/internal/mutator"
	"github.com/omnibuf/omnibuf-crucible/internal/oracle"
	"github.com/omnibuf/omnibuf-crucible/internal/protocol"
	"github.com/omnibuf/omnibuf-crucible/internal/wire"
)

// FuzzWireValidateAndAST ensures OmniBuf wire validation, canonical map checking,
// and protocol request/response decoding never panic on arbitrary byte streams.
func FuzzWireValidateAndAST(f *testing.F) {
	for _, av := range mutator.GenerateAdversarialSuite() {
		f.Add(av.Payload)
	}
	f.Add([]byte{})
	f.Add([]byte{0x21, 0x01})
	f.Add([]byte{0x19, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = wire.ValidatePacket(data)
		_ = wire.VerifyCanonicalStringMapOrder(data)
		_ = wire.HasField0(data)

		var req protocol.ConformanceRequest
		_ = protocol.UnmarshalRequest(data, &req)
		var resp protocol.ConformanceResponse
		_ = protocol.UnmarshalResponse(data, &resp)

		// Framing round-trip invariance on arbitrary payload embedded inside ConformanceRequest.
		orig := &protocol.ConformanceRequest{
			TestName:       "fuzz",
			MessageType:    "omnibuf.conformance.TestAllTypes",
			Tier:           uint32(protocol.TestTierBlind),
			OmniBufPayload: data,
		}
		var buf bytes.Buffer
		if err := protocol.WriteRequestFrame(&buf, orig); err != nil {
			t.Fatalf("WriteRequestFrame failed: %v", err)
		}
		var decoded protocol.ConformanceRequest
		if err := protocol.ReadRequestFrame(&buf, &decoded); err != nil {
			t.Fatalf("ReadRequestFrame failed: %v", err)
		}
		if !bytes.Equal(decoded.OmniBufPayload, data) {
			t.Fatalf("payload corrupted across frame round-trip")
		}
	})
}

// FuzzASTAndRawMutator verifies generated valid ASTs always satisfy wire invariants
// and raw mutations remain bounded without panicking.
func FuzzASTAndRawMutator(f *testing.F) {
	f.Add(uint64(1), uint64(2), []byte{0x21, 0x05})
	f.Add(uint64(42), uint64(1337), []byte{0x35, 0x05, 'h', 'i'})

	astGen := mutator.NewASTGenerator()
	rawMut := mutator.NewRawMutator(mutator.DefaultDictionary())

	f.Fuzz(func(t *testing.T, s1, s2 uint64, seed []byte) {
		rng := rand.New(rand.NewPCG(s1, s2))
		msg := astGen.GenerateValid(rng, "TestAllTypes", 0)
		encoded := msg.Emit()
		if err := wire.ValidatePacket(encoded); err != nil {
			t.Fatalf("valid AST failed ValidatePacket: %v", err)
		}
		mut := rawMut.Mutate(rng, seed, encoded)
		_ = wire.ValidatePacket(mut)
	})
}

// FuzzCanonicalJSON verifies NormalizeJSON never panics on arbitrary input strings.
func FuzzCanonicalJSON(f *testing.F) {
	f.Add(`{"a":1,"b":-0.0,"c":[1,2,3]}`)
	f.Add(`{"x":"NaN","y":18446744073709551615}`)
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _ = oracle.NormalizeJSON(raw)
	})
}
