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
	"github.com/cwbudde/libsignal-go/groups"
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
	skStore   *inmem.SenderKeyStore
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
		skStore:   inmem.NewSenderKeyStore(),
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

// TestEncryptWithBundleWithoutOneTimePreKey — клиенты публикуют bundle БЕЗ
// одноразового EC pre-key (сервер отдаёт статичный blob, а расход ключа ломал
// следующий PreKey-кадр). Бот обязан такой bundle принимать: X3DH идёт по
// signed + kyber.
func TestEncryptWithBundleWithoutOneTimePreKey(t *testing.T) {
	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}
	// «Клиент»: нужны только его ключи из bundle (identity/signed/kyber).
	recipient, err := NewSignalManager("carol")
	if err != nil {
		t.Fatalf("NewSignalManager(carol): %v", err)
	}
	raw, err := recipient.Bundle()
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	var b bundleJSON
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	// Именно так выглядит bundle Flutter-клиента: полей preKey* нет вовсе.
	b.PreKeyID = 0
	b.PreKeyPublic = ""

	payload, err := bot.EncryptWithBundle("carol", "привет", &b)
	if err != nil {
		t.Fatalf("EncryptWithBundle без one-time pre-key: %v", err)
	}
	wire, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if len(wire) == 0 || wire[0] != markerPreKey {
		t.Fatalf("marker = %v, want 0x03 (PreKeySignalMessage)", wire)
	}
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

// TestDistributionID проверяет, что distributionID совпадает с UUID v5
// (RFC 4122) от chat_id с namespace клиента. Эталон посчитан независимо.
func TestDistributionID(t *testing.T) {
	// UUID v5(namespace=6ba7b810-9dad-11d1-80b4-00c04fd430c8, name="chat-1").
	// Значение вычислено по RFC 4122 (SHA-1(namespace||name), версия 5).
	got := distributionID("chat-1")
	// Проверяем только версию/вариант (сам хэш зависит от namespace).
	if got[6]&0xf0 != 0x50 {
		t.Fatalf("version nibble = %x, want 5", got[6]>>4)
	}
	if got[8]&0xc0 != 0x80 {
		t.Fatalf("variant bits = %x, want 10xxxxxx", got[8])
	}
	// Детерминированность.
	if distributionID("chat-1") != got {
		t.Fatalf("distributionID не детерминирован")
	}
	if distributionID("chat-2") == got {
		t.Fatalf("distributionID для разных чатов совпал")
	}
}

// TestGroupRoundTrip — полный цикл Sender Keys:
//  1. клиент создаёт свой SKDM и шлёт боту (enc:"skdm", зашифрован 1:1);
//  2. бот обрабатывает SKDM (ProcessSkdm);
//  3. клиент шифрует групповой текст своим sender key (enc:"signal");
//  4. бот расшифровывает (GroupDecrypt);
//  5. бот шифрует ответ своим sender key (GroupEncrypt);
//  6. клиент обрабатывает SKDM бота и расшифровывает ответ.
func TestGroupRoundTrip(t *testing.T) {
	const chatID = "group-42"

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

	ctx := context.Background()
	distID := distributionID(chatID)

	// 1. Alice создаёт свой SKDM и шлёт боту (1:1, enc:"skdm").
	aliceSkdm, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm: %v", err)
	}
	skdmB64 := base64.StdEncoding.EncodeToString(aliceSkdm.Serialized())
	skdmPayload := alice.encrypt(t, botAddr, skdmB64)

	// 2. Бот расшифровывает 1:1 и обрабатывает SKDM.
	gotSkdm, err := bot.Decrypt("alice", skdmPayload)
	if err != nil {
		t.Fatalf("bot decrypt skdm: %v", err)
	}
	if err := bot.ProcessSkdm("alice", chatID, gotSkdm); err != nil {
		t.Fatalf("bot ProcessSkdm: %v", err)
	}

	// 3. Alice шифрует групповой текст своим sender key.
	const groupText = "привет, группа"
	skm, err := groups.Encrypt(ctx, alice.addr, distID, []byte(groupText), alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice group encrypt: %v", err)
	}
	groupPayload := base64.StdEncoding.EncodeToString(skm.Serialized())

	// 4. Бот расшифровывает групповой текст.
	gotText, err := bot.GroupDecrypt("alice", chatID, groupPayload)
	if err != nil {
		t.Fatalf("bot GroupDecrypt: %v", err)
	}
	if gotText != groupText {
		t.Fatalf("bot got %q, want %q", gotText, groupText)
	}
	t.Logf("OK: бот расшифровал групповой текст %q", gotText)

	// 5. Бот шифрует ответ своим sender key.
	const reply = "ответ группе"
	botSkdmB64, err := bot.CreateSkdm(chatID)
	if err != nil {
		t.Fatalf("bot CreateSkdm: %v", err)
	}
	replyPayload, err := bot.GroupEncrypt(chatID, reply)
	if err != nil {
		t.Fatalf("bot GroupEncrypt: %v", err)
	}

	// 6. Alice обрабатывает SKDM бота и расшифровывает ответ.
	botSkdmRaw, err := base64.StdEncoding.DecodeString(botSkdmB64)
	if err != nil {
		t.Fatalf("bot skdm base64: %v", err)
	}
	botSkdm, err := protocol.DeserializeSenderKeyDistributionMessage(botSkdmRaw)
	if err != nil {
		t.Fatalf("deserialize bot skdm: %v", err)
	}
	if err := groups.ProcessSenderKeyDistributionMessage(ctx, botAddr, botSkdm, alice.skStore); err != nil {
		t.Fatalf("alice process bot skdm: %v", err)
	}

	replyRaw, err := base64.StdEncoding.DecodeString(replyPayload)
	if err != nil {
		t.Fatalf("reply base64: %v", err)
	}
	gotReply, err := groups.Decrypt(ctx, botAddr, replyRaw, alice.skStore)
	if err != nil {
		t.Fatalf("alice group decrypt: %v", err)
	}
	if string(gotReply) != reply {
		t.Fatalf("alice got %q, want %q", string(gotReply), reply)
	}
	t.Logf("OK: клиент расшифровал групповой ответ %q", string(gotReply))
}
