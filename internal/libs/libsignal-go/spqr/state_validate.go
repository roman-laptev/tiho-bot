// Copyright 2026 libsignal-go contributors.
// SPDX-License-Identifier: AGPL-3.0-only

package spqr

import (
	"errors"
	"fmt"

	"github.com/cwbudde/libsignal-go/internal/mlkem768incr"
	"github.com/cwbudde/libsignal-go/proto"
	"google.golang.org/protobuf/encoding/protowire"
	googleproto "google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var (
	// ErrUnsupportedState identifies storage encoding outside the supported schema.
	ErrUnsupportedState = errors.New("spqr: unsupported serialized state")
	// ErrStateLimit identifies a serialized state exceeding the supported size.
	ErrStateLimit = errors.New("spqr: serialized state exceeds limit")
)

// ValidateState validates supported storage encoding without advancing,
// reserializing or normalizing caller bytes. It does not authenticate a peer or
// establish interoperability. Failures always match ErrInvalidState; unknown
// encoding and excessive size additionally match their respective sentinels.
func ValidateState(raw SerializedState) error {
	if len(raw) > 1<<20 {
		return fmt.Errorf("%w: %w", ErrInvalidState, ErrStateLimit)
	}
	var st proto.PqRatchetState
	if err := validateStateWire(raw, st.ProtoReflect().Descriptor(), 0); err != nil {
		return err
	}
	if err := (googleproto.UnmarshalOptions{RecursionLimit: 64}).Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("%w: malformed protobuf", ErrInvalidState)
	}
	if n := st.GetVersionNegotiation(); n != nil {
		if len(n.GetAuthKey()) != 32 || st.GetV1() == nil {
			return fmt.Errorf("%w: invalid negotiation", ErrInvalidState)
		}
	}
	if c := st.GetChain(); c != nil {
		if err := validateChainState(c); err != nil {
			return err
		}
	}
	if pb := st.GetV1(); pb != nil {
		if st.GetChain() == nil && st.GetVersionNegotiation() == nil {
			return fmt.Errorf("%w: missing chain and negotiation", ErrInvalidState)
		}
		s, err := v1StateFromProto(pb)
		if err != nil {
			return fmt.Errorf("%w: malformed V1 variant", ErrInvalidState)
		}
		if err := validateV1State(s); err != nil {
			return err
		}
	}
	return nil
}

// Scan every wire occurrence before decoding: protobuf oneof replacement can
// otherwise hide unknown fields or enums in a superseded branch.
func validateStateWire(raw []byte, md protoreflect.MessageDescriptor, depth int) error {
	if depth > 64 {
		return fmt.Errorf("%w: %w", ErrInvalidState, ErrStateLimit)
	}
	for len(raw) != 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return fmt.Errorf("%w: malformed tag", ErrInvalidState)
		}
		raw = raw[n:]
		fd := md.Fields().ByNumber(protoreflect.FieldNumber(number))
		if fd == nil {
			return fmt.Errorf("%w: %w: unknown field", ErrInvalidState, ErrUnsupportedState)
		}
		expected := protowire.VarintType
		if fd.Kind() == protoreflect.MessageKind || fd.Kind() == protoreflect.BytesKind {
			expected = protowire.BytesType
		}
		if kind != expected {
			return fmt.Errorf("%w: invalid field wire type", ErrInvalidState)
		}
		consumed := protowire.ConsumeFieldValue(number, kind, raw)
		if consumed < 0 {
			return fmt.Errorf("%w: malformed field", ErrInvalidState)
		}
		switch fd.Kind() {
		case protoreflect.MessageKind:
			if kind != protowire.BytesType {
				return fmt.Errorf("%w: invalid message wire type", ErrInvalidState)
			}
			inner, count := protowire.ConsumeBytes(raw)
			if count < 0 {
				return fmt.Errorf("%w: malformed message", ErrInvalidState)
			}
			if err := validateStateWire(inner, fd.Message(), depth+1); err != nil {
				return err
			}
		case protoreflect.Uint32Kind:
			value, _ := protowire.ConsumeVarint(raw)
			if value > 1<<32-1 {
				return fmt.Errorf("%w: scalar overflow", ErrInvalidState)
			}
		case protoreflect.EnumKind:
			if kind != protowire.VarintType {
				return fmt.Errorf("%w: invalid enum wire type", ErrInvalidState)
			}
			value, count := protowire.ConsumeVarint(raw)
			if count < 0 {
				return fmt.Errorf("%w: malformed enum", ErrInvalidState)
			}
			if value > 1<<31-1 {
				return fmt.Errorf("%w: %w: unknown enum", ErrInvalidState, ErrUnsupportedState)
			}
			number := protoreflect.EnumNumber(value)
			if fd.Enum().Values().ByNumber(number) == nil {
				return fmt.Errorf("%w: %w: unknown enum", ErrInvalidState, ErrUnsupportedState)
			}
		}
		raw = raw[consumed:]
	}
	return nil
}

func validateChainState(pb *proto.Chain) error {
	if _, err := chainFromProto(pb); err != nil {
		return fmt.Errorf("%w: malformed chain", ErrInvalidState)
	}
	linkCount := uint64(len(pb.GetLinks()))
	if len(pb.GetNextRoot()) != chainKeyLen || linkCount == 0 ||
		pb.GetSendEpoch() > pb.GetCurrentEpoch() || linkCount-1 > pb.GetCurrentEpoch() {
		return fmt.Errorf("%w: invalid chain metadata", ErrInvalidState)
	}
	oldest := pb.GetCurrentEpoch() - (linkCount - 1)
	if pb.GetSendEpoch() < oldest {
		return fmt.Errorf("%w: missing sending epoch", ErrInvalidState)
	}
	for i, link := range pb.GetLinks() {
		send, recv := link.GetSend(), link.GetRecv()
		active := oldest+uint64(i) >= pb.GetSendEpoch()
		if len(recv.GetNext()) != chainKeyLen || (active && len(send.GetNext()) != chainKeyLen) ||
			(!active && len(send.GetNext()) != 0 && len(send.GetNext()) != chainKeyLen) ||
			len(send.GetPrev())%keyHistoryEntry != 0 || len(recv.GetPrev())%keyHistoryEntry != 0 {
			return fmt.Errorf("%w: invalid chain key encoding", ErrInvalidState)
		}
	}
	return nil
}

func validateV1State(s *v1State) error {
	if s.epoch == 0 || s.auth == nil || len(s.auth.rootKey) != 32 || len(s.auth.macKey) != 32 {
		return fmt.Errorf("%w: invalid V1 authenticator", ErrInvalidState)
	}
	check := func(raw []byte, size int) bool { return len(raw) == size }
	valid := true
	switch s.tag {
	case tagKeysSampled:
		valid = check(s.ek, mlkem768incr.PublicKey2Size) && check(s.dk, mlkem768incr.DecapsulationKeySize)
	case tagHeaderSent:
		valid = check(s.dk, mlkem768incr.DecapsulationKeySize)
	case tagCt1Received, tagEkSentCt1Received:
		valid = check(s.dk, mlkem768incr.DecapsulationKeySize) && check(s.ct1, mlkem768incr.Ciphertext1Size)
	case tagHeaderReceived:
		valid = check(s.hdr, mlkem768incr.PublicKey1Size)
	case tagCt1Sampled, tagCt1Acknowledged:
		valid = check(s.hdr, mlkem768incr.PublicKey1Size) && check(s.es, mlkem768incr.EncapsStateSize) && check(s.ct1, mlkem768incr.Ciphertext1Size)
	case tagEkReceivedCt1Sampled:
		valid = check(s.es, mlkem768incr.EncapsStateSize) && check(s.ek, mlkem768incr.PublicKey2Size) && check(s.ct1, mlkem768incr.Ciphertext1Size)
	}
	if !valid {
		return fmt.Errorf("%w: invalid V1 key encoding", ErrInvalidState)
	}
	return nil
}
