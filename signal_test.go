package main

// signal_test.go — round-trip тест E2E для бота.
//
// Эмулируем клиента (Alice) через libsignal: берём bundle бота, устанавливаем
// сессию, шлём PreKeySignalMessage. Бот расшифровывает, отвечает, клиент
// расшифровывает ответ. Проверяем двустороннюю связь.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/cwbudde/libsignal-go/address"
	"github.com/cwbudde/libsignal-go/curve"
	"github.com/cwbudde/libsignal-go/kem"
	"github.com/cwbudde/libsignal-go/protocol"
	"github.com/cwbudde/libsignal-go/session"
	"github.com/cwbudde/libsignal-go/stores/inmem"
)

// clientSession — эмуляция Flutter-клиента (Alice) для теста.
type clientSession struct {
	identity  curve.KeyPair
	regID     uint32
	idStore   *inmem.IdentityKeyStore
	sessStore *inmem.SessionStore
	addr      address.ProtocolAddress
}

// newClient создаёт клиента с именем name.
func newClient(t *testing.T, name string) *clientSession {
	t.Helper()
	identity, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	dev, err := address.NewDeviceID(1)
	if err != nil {
		t.Fatalf("device id: %v", err)
	}
	const regID = uint32(1001)
	return &clientSession{
		identity:  identity,
		regID:     regID,
		idStore:   inmem.NewIdentityKeyStore(identity, regID),
		sessStore: inmem.NewSessionStore(),
		addr:      address.NewProtocolAddress(name, dev),
	}
}

// processBundle разбирает JSON bundle бота и устанавливает сессию клиента.
func (c *clientSession) processBundle(t *testing.T, botAddr address.ProtocolAddress, bundleBytes []byte) {
	t.Helper()

	var b bundleJSON
	if err := json.Unmarshal(bundleBytes, &b); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	dec := func(s string) []byte {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("base64 decode: %v", err)
		}
		return raw
	}

	preKeyPub, err := curve.DeserializePublicKey(dec(b.PreKeyPublic))
	if err != nil {
		t.Fatalf("preKey: %v", err)
	}
	signedPub, err := curve.DeserializePublicKey(dec(b.SignedPreKeyPublic))
	if err != nil {
		t.Fatalf("signedPreKey: %v", err)
	}
	identityPub, err := curve.DeserializePublicKey(dec(b.IdentityKey))
	if err != nil {
		t.Fatalf("identityKey: %v", err)
	}
	kyberPub, err := kem.DeserializePublicKey(dec(b.KyberPreKeyPublic))
	if err != nil {
		t.Fatalf("kyberPreKey: %v", err)
	}

	preKeyID := b.PreKeyID
	pb, err := session.NewPreKeyBundle(session.PreKeyBundleParams{
		RegistrationID:  b.RegistrationID,
		DeviceID:        b.DeviceID,
		PreKeyID:        &preKeyID,
		PreKey:          &preKeyPub,
		SignedPreKeyID:  b.SignedPreKeyID,
		SignedPreKey:    signedPub,
		SignedPreKeySig: dec(b.SignedPreKeySignature),
		KyberPreKeyID:   b.KyberPreKeyID,
		KyberPreKey:     kyberPub,
		KyberPreKeySig:  dec(b.KyberPreKeySignature),
		IdentityKey:     identityPub,
	})
	if err != nil {
		t.Fatalf("NewPreKeyBundle: %v", err)
	}

	if err := session.ProcessPreKeyBundle(context.Background(), rand.Reader, botAddr, pb, c.sessStore, c.idStore); err != nil {
		t.Fatalf("ProcessPreKeyBundle: %v", err)
	}
}

// encrypt шифрует сообщение боту, возвращает base64 payload.
func (c *clientSession) encrypt(t *testing.T, botAddr address.ProtocolAddress, plaintext string) string {
	t.Helper()
	sig, preKey, err := session.Encrypt(context.Background(), []byte(plaintext), botAddr, c.sessStore, c.idStore, nil, rand.Reader)
	if err != nil {
		t.Fatalf("client encrypt: %v", err)
	}
	// Как реальный клиент: маркер типа в первом байте (0x03 PreKey / 0x02 Signal).
	var wire []byte
	marker := byte(markerSignal)
	if preKey != nil {
		wire = preKey.Serialize()
		marker = markerPreKey
	} else {
		wire = sig.Serialize()
	}
	out := make([]byte, 0, len(wire)+1)
	out = append(out, marker)
	out = append(out, wire...)
	return base64.StdEncoding.EncodeToString(out)
}

// decrypt расшифровывает ответ бота (base64 payload).
func (c *clientSession) decrypt(t *testing.T, botAddr address.ProtocolAddress, payloadB64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	// Снимаем маркер типа (как реальный клиент: raw[0] — маркер).
	raw = stripMarker(raw)
	// Ответ бота может быть PreKeySignalMessage (первый) или SignalMessage.
	if pk, err := protocol.DeserializePreKeySignalMessage(raw); err == nil {
		// Клиент уже установил сессию, поэтому берём внутренний SignalMessage.
		pt, err := session.Decrypt(context.Background(), pk.Message(), botAddr, c.sessStore, rand.Reader)
		if err != nil {
			t.Fatalf("client decrypt (prekey): %v", err)
		}
		return string(pt)
	}
	sig, err := protocol.DeserializeSignalMessage(raw)
	if err != nil {
		t.Fatalf("deserialize reply: %v", err)
	}
	pt, err := session.Decrypt(context.Background(), sig, botAddr, c.sessStore, rand.Reader)
	if err != nil {
		t.Fatalf("client decrypt: %v", err)
	}
	return string(pt)
}

func TestSignalRoundTrip(t *testing.T) {
	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}

	bundleBytes, err := bot.Bundle()
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}

	dev, _ := address.NewDeviceID(1)
	botAddr := address.NewProtocolAddress("DeepSeek", dev)

	alice := newClient(t, "alice")
	alice.processBundle(t, botAddr, bundleBytes)

	// 1. Alice -> бот.
	msg := "привет, бот"
	payload := alice.encrypt(t, botAddr, msg)
	got, err := bot.Decrypt("alice", payload)
	if err != nil {
		t.Fatalf("bot Decrypt: %v", err)
	}
	if got != msg {
		t.Fatalf("bot got %q, want %q", got, msg)
	}
	t.Logf("OK: бот расшифровал %q", got)

	// 2. Бот -> Alice (ответ).
	reply := "привет, клиент"
	replyPayload, err := bot.Encrypt("alice", reply)
	if err != nil {
		t.Fatalf("bot Encrypt: %v", err)
	}
	gotReply := alice.decrypt(t, botAddr, replyPayload)
	if gotReply != reply {
		t.Fatalf("client got %q, want %q", gotReply, reply)
	}
	t.Logf("OK: клиент расшифровал ответ %q", gotReply)

	// 3. Второе сообщение Alice -> бот (обычный SignalMessage, не PreKey).
	msg2 := "второе сообщение"
	payload2 := alice.encrypt(t, botAddr, msg2)
	got2, err := bot.Decrypt("alice", payload2)
	if err != nil {
		t.Fatalf("bot Decrypt #2: %v", err)
	}
	if got2 != msg2 {
		t.Fatalf("bot got %q, want %q", got2, msg2)
	}
	t.Logf("OK: бот расшифровал второе сообщение %q", got2)
}

func TestSignalTOFU(t *testing.T) {
	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}
	bundleBytes, _ := bot.Bundle()

	dev, _ := address.NewDeviceID(1)
	botAddr := address.NewProtocolAddress("DeepSeek", dev)

	// Первый клиент (alice) — устанавливает сессию и шлёт сообщение.
	alice1 := newClient(t, "alice")
	alice1.processBundle(t, botAddr, bundleBytes)
	p1 := alice1.encrypt(t, botAddr, "первый")
	if _, err := bot.Decrypt("alice", p1); err != nil {
		t.Fatalf("bot Decrypt #1: %v", err)
	}

	// «Переустановка»: новый клиент с тем же именем, но новым identity key.
	alice2 := newClient(t, "alice")
	alice2.processBundle(t, botAddr, bundleBytes)
	p2 := alice2.encrypt(t, botAddr, "после переустановки")
	got, err := bot.Decrypt("alice", p2)
	if err != nil {
		t.Fatalf("bot Decrypt after TOFU: %v", err)
	}
	if got != "после переустановки" {
		t.Fatalf("bot got %q", got)
	}
	t.Logf("OK: TOFU — бот принял новый ключ и расшифровал %q", got)
}
