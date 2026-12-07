package spqr_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cwbudde/libsignal-go/proto"
	"github.com/cwbudde/libsignal-go/spqr"
	"google.golang.org/protobuf/encoding/protowire"
	googleproto "google.golang.org/protobuf/proto"
)

func validationFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name) //nolint:gosec // Names are fixed committed fixtures, never external input.
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validationInitial(t *testing.T) *proto.PqRatchetState {
	t.Helper()
	raw, err := spqr.InitialState(spqr.Params{
		Direction: proto.Direction_A_2_B, Version: proto.Version_V_1,
		MinVersion: proto.Version_V_0, AuthKey: bytes.Repeat([]byte{0x42}, 32),
		ChainParams: &proto.ChainParams{},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := spqr.DecodeState(raw)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func validationMarshal(t *testing.T, st *proto.PqRatchetState) []byte {
	t.Helper()
	raw, err := googleproto.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestValidateStateSupportedForms(t *testing.T) {
	active := validationFixture(t, "issue1275_a_state.in")
	st, err := spqr.DecodeState(active)
	if err != nil || st.GetChain() == nil {
		t.Fatal("fixture has no established chain", err)
	}
	st.Inner, st.VersionNegotiation = nil, nil
	for name, raw := range map[string][]byte{
		"empty V0":              nil,
		"initial V1 minimum V0": validationMarshal(t, validationInitial(t)),
		"active V1":             active,
		"other active V1":       validationFixture(t, "issue1275_b_state.in"),
		"negotiated V0 chain":   validationMarshal(t, st),
	} {
		t.Run(name, func(t *testing.T) {
			if err := spqr.ValidateState(raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateStateUnknownEncoding(t *testing.T) {
	for _, name := range []string{"root", "negotiation", "variant", "auth", "direction", "version"} {
		t.Run(name, func(t *testing.T) {
			st := validationInitial(t)
			unknown := []byte{0xf8, 0x07, 0x01}
			switch name {
			case "root":
				st.ProtoReflect().SetUnknown(unknown)
			case "negotiation":
				st.VersionNegotiation.ProtoReflect().SetUnknown(unknown)
			case "variant":
				st.GetV1().GetKeysUnsampled().ProtoReflect().SetUnknown(unknown)
			case "auth":
				st.GetV1().GetKeysUnsampled().GetUc().Auth.ProtoReflect().SetUnknown(unknown)
			case "direction":
				st.VersionNegotiation.Direction = proto.Direction(99)
			case "version":
				st.VersionNegotiation.MinVersion = proto.Version(99)
			}
			err := spqr.ValidateState(validationMarshal(t, st))
			if !errors.Is(err, spqr.ErrUnsupportedState) || !errors.Is(err, spqr.ErrInvalidState) {
				t.Fatal(err)
			}
		})
	}
	if err := spqr.ValidateState([]byte{0xf8, 0x07, 0x01}); !errors.Is(err, spqr.ErrUnsupportedState) {
		t.Fatal(err)
	}
	// A later known oneof branch must not hide unsupported bytes in the former branch.
	st := validationInitial(t)
	st.GetV1().GetKeysUnsampled().GetUc().Auth.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
	other, err := spqr.InitialState(spqr.Params{Direction: proto.Direction_B_2_A, Version: proto.Version_V_1, AuthKey: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	raw := append(validationMarshal(t, st), other...)
	if err := spqr.ValidateState(raw); !errors.Is(err, spqr.ErrUnsupportedState) {
		t.Fatal("superseded branch bypassed validation", err)
	}
}

func TestValidateStateShape(t *testing.T) {
	for _, name := range []string{"missing variant", "missing authenticator", "short key", "wrong scalar wire type", "missing negotiation key", "no chain or negotiation", "short chain root", "missing chain params"} {
		t.Run(name, func(t *testing.T) {
			st := validationInitial(t)
			switch name {
			case "missing variant":
				st.Inner = &proto.PqRatchetState_V1{V1: &proto.V1State{}}
			case "missing authenticator":
				st.GetV1().GetKeysUnsampled().GetUc().Auth = nil
			case "short key":
				st.GetV1().GetKeysUnsampled().GetUc().Auth.RootKey = []byte{1}
			case "wrong scalar wire type":
				st.GetV1().GetKeysUnsampled().GetUc().Auth.ProtoReflect().SetUnknown([]byte{0x08, 0x01})
			case "missing negotiation key":
				st.VersionNegotiation.AuthKey = nil
			case "no chain or negotiation":
				st.VersionNegotiation = nil
			case "short chain root", "missing chain params":
				var err error
				st, err = spqr.DecodeState(validationFixture(t, "issue1275_a_state.in"))
				if err != nil {
					t.Fatal(err)
				}
				if name == "short chain root" {
					st.Chain.NextRoot = []byte{1}
				} else {
					st.Chain.Params = nil
				}
			}
			if err := spqr.ValidateState(validationMarshal(t, st)); !errors.Is(err, spqr.ErrInvalidState) {
				t.Fatal(err)
			}
		})
	}
	if err := spqr.ValidateState([]byte{0x0a, 0xff}); !errors.Is(err, spqr.ErrInvalidState) {
		t.Fatal(err)
	}
	if err := spqr.ValidateState([]byte{0x08, 0x01}); !errors.Is(err, spqr.ErrInvalidState) {
		t.Fatal("wrong wire type accepted", err)
	}
}

func TestValidateStateLimits(t *testing.T) {
	if err := spqr.ValidateState(make([]byte, (1<<20)+1)); !errors.Is(err, spqr.ErrStateLimit) || !errors.Is(err, spqr.ErrInvalidState) {
		t.Fatal(err)
	}
	if err := spqr.ValidateState(make([]byte, 1<<20)); errors.Is(err, spqr.ErrStateLimit) {
		t.Fatal("size boundary rejected", err)
	}
	// Unknown groups can be recursively nested even though the known schema is acyclic.
	deep := append(bytes.Repeat([]byte{0xfb, 0x07}, 65), bytes.Repeat([]byte{0xfc, 0x07}, 65)...)
	if err := spqr.ValidateState(deep); !errors.Is(err, spqr.ErrInvalidState) {
		t.Fatal(err)
	}
}

func TestValidateStateNonMutation(t *testing.T) {
	for _, raw := range [][]byte{validationFixture(t, "issue1275_b_state.in"), []byte{0x0a, 0xff}, []byte{0xf8, 0x07, 0x01}} {
		before := sha256.Sum256(raw)
		err := spqr.ValidateState(raw)
		if sha256.Sum256(raw) != before {
			t.Fatal("validator modified caller bytes")
		}
		if err != nil && strings.Contains(err.Error(), "[248 7 1]") {
			t.Fatal("error exposes record bytes")
		}
	}
}

func TestValidateStateActiveChainKeys(t *testing.T) {
	for _, direction := range []string{"receive", "active send"} {
		t.Run(direction, func(t *testing.T) {
			st, err := spqr.DecodeState(validationFixture(t, "issue1275_a_state.in"))
			if err != nil {
				t.Fatal(err)
			}
			for _, link := range st.Chain.Links {
				if direction == "receive" {
					link.Recv.Next = nil
				} else {
					link.Send.Next = nil
				}
			}
			if err := spqr.ValidateState(validationMarshal(t, st)); !errors.Is(err, spqr.ErrInvalidState) {
				t.Fatal("empty active chain accepted", err)
			}
		})
	}
}

func TestValidateStateScalarOverflow(t *testing.T) {
	st, err := spqr.DecodeState(validationFixture(t, "issue1275_a_state.in"))
	if err != nil {
		t.Fatal(err)
	}
	direction := st.Chain.Links[0].Recv
	direction.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1<<32))
	if err := spqr.ValidateState(validationMarshal(t, st)); !errors.Is(err, spqr.ErrInvalidState) {
		t.Fatal("overflowed counter accepted", err)
	}
}
