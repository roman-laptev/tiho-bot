package main

// signal.go — E2E-шифрование для бота (libsignal, PQXDH = X3DH + Kyber1024).
//
// Бот выступает в роли получателя (Bob) для входящих сообщений от клиентов
// и в роли отправителя (Alice) для ответов. Ключи хранятся ТОЛЬКО в памяти:
// при рестарте бот генерирует новые ключи и переопубликовывает bundle, а
// клиенты переустанавливают сессию через TOFU (смена identity key).
//
// Схема (совместима с Flutter-клиентом, см. client/lib/services/signal_service.dart):
//   1. Бот публикует PreKeyBundle на сервере (POST /keys).
//   2. Клиент берёт bundle (GET /keys/{bot}), устанавливает сессию и шлёт
//      PreKeySignalMessage (enc:"signal", payload = base64).
//   3. Бот парсит PreKeySignalMessage, вызывает InitializeBobSession и
//      расшифровывает внутренний SignalMessage.
//   4. Ответы бот шифрует через session.Encrypt (первый ответ может быть
//      PreKeySignalMessage, далее — обычный SignalMessage).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/cwbudde/libsignal-go/address"
	"github.com/cwbudde/libsignal-go/curve"
	"github.com/cwbudde/libsignal-go/kem"
	"github.com/cwbudde/libsignal-go/protocol"
	"github.com/cwbudde/libsignal-go/session"
	"github.com/cwbudde/libsignal-go/stores/inmem"
)

// Идентификаторы ключей бота (фиксированные: bundle стабилен в рамках жизни
// процесса, пока ключи не перегенерированы).
const (
	botDeviceID        = uint32(1)
	botSignedPreKeyID  = uint32(1)
	botKyberPreKeyID   = uint32(1)
	botOneTimePreKeyID = uint32(1)
)

// SignalManager хранит ключи бота и сторы libsignal (в памяти).
type SignalManager struct {
	mu sync.Mutex

	identity  curve.KeyPair
	signedPre curve.KeyPair
	oneTime   curve.KeyPair
	kyber     kem.KeyPair
	regID     uint32

	// Подписи (XEdDSA) над signed pre-key и kyber pre-key.
	signedSig []byte
	kyberSig  []byte

	// Сторы libsignal (в памяти).
	identityStore *inmem.IdentityKeyStore
	sessionStore  *inmem.SessionStore

	// Адрес бота (для сессий: имя = client_id, device = 1).
	selfAddr address.ProtocolAddress
}

// NewSignalManager создаёт менеджер и генерирует ключи.
// clientID — имя бота на сервере (например, "DeepSeek").
func NewSignalManager(clientID string) (*SignalManager, error) {
	dev, err := address.NewDeviceID(botDeviceID)
	if err != nil {
		return nil, fmt.Errorf("device id: %w", err)
	}

	identity, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity key: %w", err)
	}
	signedPre, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("signed pre-key: %w", err)
	}
	oneTime, err := curve.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("one-time pre-key: %w", err)
	}
	kyber, err := kem.GenerateKeyPair(kem.KeyTypeKyber1024, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("kyber pre-key: %w", err)
	}

	// Подписи identity-ключом (XEdDSA) над сериализованными публичными ключами.
	signedSig, err := identity.PrivateKey.CalculateSignature(rand.Reader, signedPre.PublicKey.Serialize())
	if err != nil {
		return nil, fmt.Errorf("sign signed pre-key: %w", err)
	}
	kyberSig, err := identity.PrivateKey.CalculateSignature(rand.Reader, kyber.PublicKey.Serialize())
	if err != nil {
		return nil, fmt.Errorf("sign kyber pre-key: %w", err)
	}

	// registrationId — случайный uint32 (как у клиента).
	var regBuf [4]byte
	if _, err := io.ReadFull(rand.Reader, regBuf[:]); err != nil {
		return nil, fmt.Errorf("registration id: %w", err)
	}
	regID := uint32(regBuf[0])<<24 | uint32(regBuf[1])<<16 | uint32(regBuf[2])<<8 | uint32(regBuf[3])

	return &SignalManager{
		identity:      identity,
		signedPre:     signedPre,
		oneTime:       oneTime,
		kyber:         kyber,
		regID:         regID,
		signedSig:     signedSig,
		kyberSig:      kyberSig,
		identityStore: inmem.NewIdentityKeyStore(identity, regID),
		sessionStore:  inmem.NewSessionStore(),
		selfAddr:      address.NewProtocolAddress(clientID, dev),
	}, nil
}

// bundleJSON — формат bundle, совместимый с клиентом (signal_service.dart).
type bundleJSON struct {
	RegistrationID        uint32 `json:"registrationId"`
	DeviceID              uint32 `json:"deviceId"`
	PreKeyID              uint32 `json:"preKeyId"`
	PreKeyPublic          string `json:"preKeyPublic"`
	SignedPreKeyID        uint32 `json:"signedPreKeyId"`
	SignedPreKeyPublic    string `json:"signedPreKeyPublic"`
	SignedPreKeySignature string `json:"signedPreKeySignature"`
	IdentityKey           string `json:"identityKey"`
	KyberPreKeyID         uint32 `json:"kyberPreKeyId"`
	KyberPreKeyPublic     string `json:"kyberPreKeyPublic"`
	KyberPreKeySignature  string `json:"kyberPreKeySignature"`
}

// Bundle собирает JSON pre-key bundle бота (для POST /keys).
func (m *SignalManager) Bundle() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	b := bundleJSON{
		RegistrationID:        m.regID,
		DeviceID:              botDeviceID,
		PreKeyID:              botOneTimePreKeyID,
		PreKeyPublic:          base64.StdEncoding.EncodeToString(m.oneTime.PublicKey.Serialize()),
		SignedPreKeyID:        botSignedPreKeyID,
		SignedPreKeyPublic:    base64.StdEncoding.EncodeToString(m.signedPre.PublicKey.Serialize()),
		SignedPreKeySignature: base64.StdEncoding.EncodeToString(m.signedSig),
		IdentityKey:           base64.StdEncoding.EncodeToString(m.identity.PublicKey.Serialize()),
		KyberPreKeyID:         botKyberPreKeyID,
		KyberPreKeyPublic:     base64.StdEncoding.EncodeToString(m.kyber.PublicKey.Serialize()),
		KyberPreKeySignature:  base64.StdEncoding.EncodeToString(m.kyberSig),
	}
	return json.Marshal(b)
}

// PublishBundle публикует bundle на сервере (POST /keys).
// httpBase — например "http://127.0.0.1:8080", token — Bearer-токен бота.
func (m *SignalManager) PublishBundle(httpBase, token string) error {
	body, err := m.Bundle()
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, httpBase+"/keys", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("publish bundle: status %d: %s", resp.StatusCode, truncate(string(msg), 200))
	}
	log.Printf("signal: bundle published")
	return nil
}

// Decrypt расшифровывает входящий payload (base64) от собеседника from.
// Поддерживает и PreKeySignalMessage (первое сообщение), и обычный
// SignalMessage. При смене identity-ключа собеседника (TOFU) — сбрасывает
// сессию, принимает новый ключ и повторяет расшифровку.
func (m *SignalManager) Decrypt(from, payloadB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", fmt.Errorf("base64: %w", err)
	}

	// Клиент кладёт маркер типа в первый байт payload (0x03 — PreKeySignalMessage,
	// 0x02 — SignalMessage), затем сериализованное сообщение. Снимаем маркер,
	// иначе Go-порт прочитает его как версию → "legacy ciphertext version: 0".
	raw = stripMarker(raw)
	if len(raw) == 0 {
		return "", fmt.Errorf("empty payload")
	}

	pt, err := m.decryptOnce(from, raw)
	if err == nil {
		return string(pt), nil
	}

	// TOFU: собеседник переустановил приложение — его identity key изменился.
	if errors.Is(err, session.ErrUntrustedIdentity) {
		log.Printf("signal: identity changed for %s, resetting session (TOFU)", from)
		if rerr := m.resetSession(from); rerr != nil {
			return "", fmt.Errorf("tofu reset: %w", rerr)
		}
		pt, err = m.decryptOnce(from, raw)
		if err != nil {
			return "", err
		}
		return string(pt), nil
	}
	return "", err
}

// decryptOnce — одна попытка расшифровки без TOFU-логики.
func (m *SignalManager) decryptOnce(from string, raw []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ctx := context.Background()
	fromAddr := m.remoteAddr(from)

	// Пробуем PreKeySignalMessage (первое сообщение от собеседника).
	if pk, err := protocol.DeserializePreKeySignalMessage(raw); err == nil {
		return m.decryptPreKey(ctx, fromAddr, pk)
	}

	// Иначе — обычный SignalMessage.
	sig, err := protocol.DeserializeSignalMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("deserialize: %w", err)
	}
	return session.Decrypt(ctx, sig, fromAddr, m.sessionStore, rand.Reader)
}

// decryptPreKey устанавливает сессию получателя (Bob) из PreKeySignalMessage
// и расшифровывает внутренний SignalMessage.
func (m *SignalManager) decryptPreKey(ctx context.Context, fromAddr address.ProtocolAddress, pk *protocol.PreKeySignalMessage) ([]byte, error) {
	kyberCipher := pk.KyberCiphertext()
	if len(kyberCipher) == 0 {
		return nil, fmt.Errorf("pre-key message without kyber ciphertext")
	}

	// Проверка TOFU: если ключ собеседника уже известен и отличается — ошибка.
	theirIdentity := pk.IdentityKey()
	if known, ok, err := m.identityStore.GetIdentity(ctx, fromAddr); err != nil {
		return nil, fmt.Errorf("get identity: %w", err)
	} else if ok && !known.Equal(theirIdentity) {
		return nil, fmt.Errorf("%w: %s", session.ErrUntrustedIdentity, fromAddr.String())
	}

	// Диагностика: какие id ключей пришли от клиента и совпадают ли они с
	// опубликованными ботом. Если нет — клиент использует устаревший bundle.
	preKeyID := "nil"
	if id := pk.PreKeyID(); id != nil {
		preKeyID = fmt.Sprintf("%d", *id)
	}
	kyberID := "nil"
	if id := pk.KyberPreKeyID(); id != nil {
		kyberID = fmt.Sprintf("%d", *id)
	}
	kyberTag := byte(0)
	if len(kyberCipher) > 0 {
		kyberTag = kyberCipher[0]
	}
	log.Printf("signal: prekey msg from=%s ver=%d preKeyId=%s (bot=%d) signedPreKeyId=%d (bot=%d) kyberPreKeyId=%s (bot=%d) regId=%d kyberLen=%d kyberTag=0x%02x innerPqrLen=%d",
		fromAddr.String(), pk.MessageVersion(), preKeyID, botOneTimePreKeyID,
		pk.SignedPreKeyID(), botSignedPreKeyID, kyberID, botKyberPreKeyID,
		pk.RegistrationID(), len(kyberCipher), kyberTag, len(pk.Message().PQRatchet()))

	// One-time pre-key (DH4) опционален: участвует, только если сообщение
	// ссылается на него (pk.PreKeyID() != nil). Иначе DH4 не должен входить
	// в секрет, иначе MAC не сойдётся.
	var ourOneTime *curve.KeyPair
	if pk.PreKeyID() != nil {
		ourOneTime = &m.oneTime
	}

	state, err := session.InitializeBobSession(session.BobParams{
		OurIdentity:   m.identity,
		OurSignedPre:  m.signedPre,
		OurOneTime:    ourOneTime,
		OurKyber:      m.kyber,
		TheirIdentity: theirIdentity,
		TheirBaseKey:  pk.BaseKey(),
		KyberCipher:   kyberCipher,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize bob session: %w", err)
	}

	inner := pk.Message()

	if err := m.sessionStore.StoreSession(ctx, fromAddr, session.NewSessionRecord(state)); err != nil {
		return nil, fmt.Errorf("store session: %w", err)
	}
	// Запоминаем identity собеседника (TOFU).
	if _, err := m.identityStore.SaveIdentity(ctx, fromAddr, theirIdentity); err != nil {
		return nil, fmt.Errorf("save identity: %w", err)
	}

	return session.Decrypt(ctx, inner, fromAddr, m.sessionStore, rand.Reader)
}

// Encrypt шифрует ответ собеседнику to. Возвращает base64 payload.
// Первый ответ может быть PreKeySignalMessage (если сессия ещё не
// подтверждена), далее — обычный SignalMessage.
func (m *SignalManager) Encrypt(to, plaintext string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ctx := context.Background()
	toAddr := m.remoteAddr(to)

	sig, preKey, err := session.Encrypt(ctx, []byte(plaintext), toAddr, m.sessionStore, m.identityStore, nil, rand.Reader)
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}

	var wire []byte
	marker := byte(markerSignal)
	if preKey != nil {
		wire = preKey.Serialize()
		marker = markerPreKey
	} else {
		wire = sig.Serialize()
	}
	// Добавляем маркер типа в первый байт (как клиент), чтобы Flutter-клиент
	// мог отличить PreKeySignalMessage от обычного SignalMessage.
	out := make([]byte, 0, len(wire)+1)
	out = append(out, marker)
	out = append(out, wire...)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Маркеры типа сообщения в первом байте payload (совместимо с клиентом,
// client/lib/services/signal_service.dart: _kMarkerPreKey/_kMarkerSignal).
const (
	markerPreKey = 0x03 // PreKeySignalMessage
	markerSignal = 0x02 // SignalMessage
)

// stripMarker снимает маркер типа из первого байта payload. Если маркер
// не распознан (например, payload без маркера), возвращает данные как есть.
func stripMarker(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	if raw[0] == markerPreKey || raw[0] == markerSignal {
		return raw[1:]
	}
	return raw
}

// DeleteSession сбрасывает сессию с собеседником (по кадру key_request).
// Следующее входящее сообщение установит новую сессию через X3DH по свежему
// bundle. Публичная обёртка над resetSession.
func (m *SignalManager) DeleteSession(from string) error {
	return m.resetSession(from)
}

// resetSession сбрасывает сессию и сохранённый identity собеседника (TOFU).
func (m *SignalManager) resetSession(from string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	ctx := context.Background()
	fromAddr := m.remoteAddr(from)

	// Удаляем сессию (StoreSession с пустым record не нужен — используем
	// перезапись при следующем InitializeBobSession). Сбрасываем identity,
	// чтобы новая расшифровка приняла новый ключ.
	if err := m.sessionStore.StoreSession(ctx, fromAddr, session.NewSessionRecord(nil)); err != nil {
		// NewSessionRecord(nil) может быть невалиден — игнорируем, главное
		// сбросить identity ниже.
		_ = err
	}
	m.identityStore.Reset()
	return nil
}

// remoteAddr — адрес собеседника (имя = client_id, device = 1).
func (m *SignalManager) remoteAddr(name string) address.ProtocolAddress {
	dev, _ := address.NewDeviceID(botDeviceID)
	return address.NewProtocolAddress(name, dev)
}
