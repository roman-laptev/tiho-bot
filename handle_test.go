package main

// handle_test.go — юнит-тест обработчика входящих кадров handleMsg (Шаг 4).
//
// Эмулируем клиента (Alice) через libsignal: шифруем сообщение боту
// (enc:"signal"), прогоняем через handleMsg с фейковыми msgSender/llmClient
// и проверяем, что:
//   1. бот расшифровал payload и передал открытый текст в LLM;
//   2. ответ LLM ушёл зашифрованным (enc:"signal") и клиент его расшифровал.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/cwbudde/libsignal-go/address"
	"github.com/cwbudde/libsignal-go/groups"
	"github.com/cwbudde/libsignal-go/protocol"
	"github.com/cwbudde/libsignal-go/stores/inmem"
)

// fakeSender — фейковый msgSender: собирает отправленные кадры.
type fakeSender struct {
	acks        []int64
	msgs        []sentMsg
	encMsgs     []sentMsg
	keyRequests []string

	// Состав чатов (chat_id -> members) и имя бота для групповой логики.
	chats    map[string][]string
	clientID string
}

type sentMsg struct {
	chatID  string
	enc     string
	payload string
	to      string
}

func (f *fakeSender) SendAck(_ string, seq int64) error {
	f.acks = append(f.acks, seq)
	return nil
}

func (f *fakeSender) SendMsg(chatID, _ /*clientMsgID*/, payload string) error {
	f.msgs = append(f.msgs, sentMsg{chatID: chatID, enc: "none", payload: payload})
	return nil
}

func (f *fakeSender) SendMsgEnc(chatID, _ /*clientMsgID*/, enc, payload string) error {
	f.encMsgs = append(f.encMsgs, sentMsg{chatID: chatID, enc: enc, payload: payload})
	return nil
}

func (f *fakeSender) SendMsgEncTo(chatID, _ /*clientMsgID*/, enc, payload, to string) error {
	f.encMsgs = append(f.encMsgs, sentMsg{chatID: chatID, enc: enc, payload: payload, to: to})
	return nil
}

func (f *fakeSender) SendKeyRequest(to string) error {
	f.keyRequests = append(f.keyRequests, to)
	return nil
}

func (f *fakeSender) ChatMembers(chatID string) []string {
	return f.chats[chatID]
}

func (f *fakeSender) ClientID() string {
	return f.clientID
}

// fakeLLM — фейковый llmClient: запоминает, что пришло, и возвращает ответ.
type fakeLLM struct {
	gotUser string
	gotMsgs []ChatMessage
	reply   string
	// calls — сколько раз вызывался Complete (проверяем, что бот не зовёт
	// LLM на нерасшифрованные/отложенные сообщения).
	calls int
}

func (f *fakeLLM) Complete(_ context.Context, user string, messages []ChatMessage) (string, error) {
	f.calls++
	f.gotUser = user
	f.gotMsgs = messages
	return f.reply, nil
}

func (f *fakeLLM) Search(_ context.Context, _ string, _ int) ([]SearchResult, error) {
	return nil, nil
}

// TestHandleMsgSignal — входящее enc:"signal" расшифровывается, ответ
// шифруется и клиент его читает.
func TestHandleMsgSignal(t *testing.T) {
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

	// Alice шифрует сообщение боту.
	const userText = "привет, бот"
	payload := alice.encrypt(t, botAddr, userText)

	sender := &fakeSender{}
	llm := &fakeLLM{reply: "привет, клиент"}
	hist := NewHistory(32, "")
	cfg := &Config{RequestTimeoutSec: 5, WebSearchEnabled: false}

	frame := map[string]any{
		"type":    "msg",
		"chat_id": "chat-1",
		"from":    "alice",
		"enc":     "signal",
		"payload": payload,
		"seq":     float64(7),
	}

	handleMsg(sender, llm, bot, hist, cfg, frame)

	// 1. Бот расшифровал и передал открытый текст в LLM.
	if llm.gotUser != "alice" {
		t.Fatalf("LLM user = %q, want alice", llm.gotUser)
	}
	if len(llm.gotMsgs) == 0 || llm.gotMsgs[len(llm.gotMsgs)-1].Content != userText {
		t.Fatalf("LLM не получил открытый текст %q, got %+v", userText, llm.gotMsgs)
	}

	// 2. Ответ ушёл зашифрованным (enc:"signal").
	if len(sender.encMsgs) != 1 {
		t.Fatalf("ожидали 1 зашифрованный ответ, got %d (plain=%d)", len(sender.encMsgs), len(sender.msgs))
	}
	if sender.encMsgs[0].enc != "signal" {
		t.Fatalf("enc ответа = %q, want signal", sender.encMsgs[0].enc)
	}

	// 3. Клиент расшифровывает ответ.
	got := alice.decrypt(t, botAddr, sender.encMsgs[0].payload)
	if got != llm.reply {
		t.Fatalf("клиент получил %q, want %q", got, llm.reply)
	}
	t.Logf("OK: enc:signal — бот расшифровал %q, ответил зашифрованно %q", userText, got)
}

// TestHandleMsgPlain — входящее enc:"none" работает как раньше (открытый текст).
func TestHandleMsgPlain(t *testing.T) {
	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}

	sender := &fakeSender{}
	llm := &fakeLLM{reply: "ответ"}
	hist := NewHistory(32, "")
	cfg := &Config{RequestTimeoutSec: 5, WebSearchEnabled: false}

	frame := map[string]any{
		"type":    "msg",
		"chat_id": "chat-1",
		"from":    "alice",
		"enc":     "none",
		"payload": "открытый текст",
		"seq":     float64(1),
	}

	handleMsg(sender, llm, bot, hist, cfg, frame)

	if len(llm.gotMsgs) == 0 || llm.gotMsgs[len(llm.gotMsgs)-1].Content != "открытый текст" {
		t.Fatalf("LLM не получил открытый текст, got %+v", llm.gotMsgs)
	}
	if len(sender.msgs) != 1 || sender.msgs[0].payload != "ответ" {
		t.Fatalf("ожидали 1 открытый ответ, got %+v", sender.msgs)
	}
	if len(sender.encMsgs) != 0 {
		t.Fatalf("не ожидали зашифрованных ответов, got %d", len(sender.encMsgs))
	}
}

// TestHandleMsgDecryptError — при ошибке расшифровки бот не падает и просит
// переотправить (системное сообщение enc:"none").
func TestHandleMsgDecryptError(t *testing.T) {
	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}

	sender := &fakeSender{}
	llm := &fakeLLM{reply: "не должно дойти"}
	hist := NewHistory(32, "")
	cfg := &Config{RequestTimeoutSec: 5, WebSearchEnabled: false}

	frame := map[string]any{
		"type":    "msg",
		"chat_id": "chat-1",
		"from":    "alice",
		"enc":     "signal",
		"payload": "невалидный-base64-или-мусор",
		"seq":     float64(1),
	}

	handleMsg(sender, llm, bot, hist, cfg, frame)

	// LLM не должен вызываться.
	if llm.gotMsgs != nil {
		t.Fatalf("LLM не должен вызываться при ошибке расшифровки, got %+v", llm.gotMsgs)
	}
	// Должно уйти системное сообщение enc:"none" с просьбой переотправить.
	if len(sender.msgs) != 1 {
		t.Fatalf("ожидали 1 системное сообщение, got %d", len(sender.msgs))
	}
	if len(sender.encMsgs) != 0 {
		t.Fatalf("не ожидали зашифрованных ответов, got %d", len(sender.encMsgs))
	}
}

// newGroupTestBot поднимает бота DeepSeek, клиента alice и фейковый сендер с
// группой chatID (участники: alice, bob, DeepSeek).
func newGroupTestBot(t *testing.T, chatID string) (*SignalManager, *clientSession, address.ProtocolAddress, *fakeSender, *fakeLLM, *History, *Config) {
	t.Helper()

	bot, err := NewSignalManager("DeepSeek")
	if err != nil {
		t.Fatalf("NewSignalManager: %v", err)
	}
	bundleBytes, err := bot.Bundle()
	if err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	dev, err := address.NewDeviceID(1)
	if err != nil {
		t.Fatalf("device id: %v", err)
	}
	botAddr := address.NewProtocolAddress("DeepSeek", dev)

	alice := newClient(t, "alice")
	alice.processBundle(t, botAddr, bundleBytes)

	sender := &fakeSender{
		chats:    map[string][]string{chatID: {"alice", "bob", "DeepSeek"}},
		clientID: "DeepSeek",
	}
	llm := &fakeLLM{reply: "ответ группе"}
	hist := NewHistory(32, "")
	// Заведомо недоступный HTTP-base: FetchBundle для bob'а быстро упадёт,
	// не блокируя тест.
	cfg := &Config{RequestTimeoutSec: 5, WsURL: "http://127.0.0.1:1"}
	return bot, alice, botAddr, sender, llm, hist, cfg
}

// sendGroupSkdm шифрует SKDM клиента 1:1 и прогоняет кадр enc:"skdm" через
// handleMsg (как это делает Flutter-клиент).
func sendGroupSkdm(t *testing.T, sender *fakeSender, bot *SignalManager, llm *fakeLLM, hist *History, cfg *Config, alice *clientSession, botAddr address.ProtocolAddress, chatID string, skdm *protocol.SenderKeyDistributionMessage, seq int64) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString(skdm.Serialized())
	payload := alice.encrypt(t, botAddr, b64)
	handleMsg(sender, llm, bot, hist, cfg, map[string]any{
		"type":    "msg",
		"chat_id": chatID,
		"from":    "alice",
		"enc":     "skdm",
		"payload": payload,
		"seq":     float64(seq),
	})
}

// sendGroupText прогоняет групповой кадр enc:"signal" через handleMsg.
func sendGroupText(sender *fakeSender, bot *SignalManager, llm *fakeLLM, hist *History, cfg *Config, chatID, payload string, seq int64) {
	handleMsg(sender, llm, bot, hist, cfg, map[string]any{
		"type":    "msg",
		"chat_id": chatID,
		"from":    "alice",
		"enc":     "signal",
		"payload": payload,
		"seq":     float64(seq),
	})
}

// TestHandleMsgGroupStateChainBuffered — воспроизводит рассинхрон из живого
// лога: отправитель ротировал sender key (новая цепочка), и его сообщение
// пришло РАНЬШЕ своего SKDM.
//
// Ожидания:
//  1. сообщение НЕ вызывает key_request (иначе клиент бесконечно пересоздаёт
//     ключи) и НЕ уходит в LLM;
//  2. после прихода SKDM отложенное сообщение расшифровывается, LLM получает
//     текст, бот отвечает в группу (enc:"signal");
//  3. клиент расшифровывает ответ бота.
func TestHandleMsgGroupStateChainBuffered(t *testing.T) {
	const chatID = "group-state"

	bot, alice, botAddr, sender, llm, hist, cfg := newGroupTestBot(t, chatID)
	ctx := context.Background()
	distID := distributionID(chatID)

	// 1. Первый SKDM (цепочка A) доходит до бота.
	skdmA, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm A: %v", err)
	}
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmA, 1)

	// 2. Клиент «сбрасывает» sender keys (как по key_request) — новая цепочка B.
	//    SKDM(B) до бота ещё не дошёл.
	alice.skStore = inmem.NewSenderKeyStore()
	skdmB, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm B: %v", err)
	}
	const groupText = "сообщение после ротации"
	skm, err := groups.Encrypt(ctx, alice.addr, distID, []byte(groupText), alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice group encrypt: %v", err)
	}
	groupPayload := base64.StdEncoding.EncodeToString(skm.Serialized())

	// 3. Сообщение цепочки B приходит раньше SKDM(B): бот его откладывает.
	sendGroupText(sender, bot, llm, hist, cfg, chatID, groupPayload, 2)
	if len(sender.keyRequests) != 0 {
		t.Fatalf("бот не должен слать key_request на unknown chain id, got %v", sender.keyRequests)
	}
	if llm.calls != 0 {
		t.Fatalf("LLM не должен вызываться до прихода SKDM, got %d", llm.calls)
	}

	// 4. Приходит SKDM(B) — отложенное сообщение расшифровывается.
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmB, 3)
	if llm.calls != 1 {
		t.Fatalf("после SKDM LLM должен вызваться 1 раз, got %d", llm.calls)
	}
	if len(llm.gotMsgs) == 0 || llm.gotMsgs[len(llm.gotMsgs)-1].Content != groupText {
		t.Fatalf("LLM не получил отложенный текст %q, got %+v", groupText, llm.gotMsgs)
	}

	// 5. Бот ответил: SKDM участникам + групповой текст (enc:"signal").
	var botSkdmPayload, botReplyPayload string
	for _, m := range sender.encMsgs {
		switch m.enc {
		case "skdm":
			if botSkdmPayload == "" {
				botSkdmPayload = m.payload
			}
		case "signal":
			botReplyPayload = m.payload
		}
	}
	if botSkdmPayload == "" || botReplyPayload == "" {
		t.Fatalf("ожидали ответ бота (skdm+signal), got %+v", sender.encMsgs)
	}

	// 6. Клиент обрабатывает SKDM бота и читает ответ.
	botSkdmB64 := alice.decrypt(t, botAddr, botSkdmPayload)
	rawSkdm, err := base64.StdEncoding.DecodeString(botSkdmB64)
	if err != nil {
		t.Fatalf("bot skdm base64: %v", err)
	}
	botSkdm, err := protocol.DeserializeSenderKeyDistributionMessage(rawSkdm)
	if err != nil {
		t.Fatalf("deserialize bot skdm: %v", err)
	}
	if err := groups.ProcessSenderKeyDistributionMessage(ctx, botAddr, botSkdm, alice.skStore); err != nil {
		t.Fatalf("alice process bot skdm: %v", err)
	}
	rawReply, err := base64.StdEncoding.DecodeString(botReplyPayload)
	if err != nil {
		t.Fatalf("reply base64: %v", err)
	}
	gotReply, err := groups.Decrypt(ctx, botAddr, rawReply, alice.skStore)
	if err != nil {
		t.Fatalf("alice group decrypt: %v", err)
	}
	if string(gotReply) != llm.reply {
		t.Fatalf("клиент получил %q, want %q", string(gotReply), llm.reply)
	}
	t.Logf("OK: отложенное сообщение расшифровано после SKDM, ответ прочитан")
}

// TestPendingGroupExpires — сообщение, не дождавшееся SKDM за pendingGroupTTL,
// выбрасывается с логом и НЕ уходит в LLM даже при последующем SKDM.
func TestPendingGroupExpires(t *testing.T) {
	const chatID = "group-ttl"

	bot, alice, botAddr, sender, llm, hist, cfg := newGroupTestBot(t, chatID)
	ctx := context.Background()
	distID := distributionID(chatID)

	skdmA, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm A: %v", err)
	}
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmA, 1)

	// Новая цепочка B: сообщение приходит без SKDM → в буфер.
	alice.skStore = inmem.NewSenderKeyStore()
	skdmB, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm B: %v", err)
	}
	skm, err := groups.Encrypt(ctx, alice.addr, distID, []byte("опоздавшее"), alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice group encrypt: %v", err)
	}
	sendGroupText(sender, bot, llm, hist, cfg, chatID, base64.StdEncoding.EncodeToString(skm.Serialized()), 2)
	if llm.calls != 0 {
		t.Fatalf("LLM не должен вызываться до SKDM, got %d", llm.calls)
	}

	// Имитируем истечение TTL фоновой чисткой.
	purgeExpiredPending(time.Now().Add(pendingGroupTTL + time.Second))
	pendingMu.Lock()
	left := len(pendingGroup[pendingKey(chatID, "alice")])
	pendingMu.Unlock()
	if left != 0 {
		t.Fatalf("просроченные сообщения должны быть выброшены, осталось %d", left)
	}

	// Приход SKDM уже не воскрешает выброшенное сообщение.
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmB, 3)
	if llm.calls != 0 {
		t.Fatalf("выброшенное сообщение не должно уходить в LLM, got %d", llm.calls)
	}
	if len(sender.encMsgs) != 0 {
		t.Fatalf("не ожидали ответа бота, got %+v", sender.encMsgs)
	}
}

// TestDrainPendingRequestsKeyOncePerChain — если SKDM пришёл, но цепочка так и
// не сошлась, key_request на ОДНУ И ТУ ЖЕ цепочку уходит только один раз
// (защита от повторной отправки SKDM на тот же ключ).
func TestDrainPendingRequestsKeyOncePerChain(t *testing.T) {
	const chatID = "group-requests"

	bot, alice, botAddr, sender, llm, hist, cfg := newGroupTestBot(t, chatID)
	ctx := context.Background()
	distID := distributionID(chatID)

	// Тест не должен зависеть от порядка запуска: сбрасываем кулдаун
	// key_request и историю запрошенных цепочек (общее состояние пакета).
	keyReqMu.Lock()
	delete(keyReqLast, "alice")
	keyReqMu.Unlock()
	chainReqMu.Lock()
	delete(chainReq, pendingKey(chatID, "alice"))
	chainReqMu.Unlock()

	skdmA, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader)
	if err != nil {
		t.Fatalf("alice create skdm A: %v", err)
	}
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmA, 1)

	// Две «чужие» цепочки (B) копятся в буфере.
	alice.skStore = inmem.NewSenderKeyStore()
	if _, err := groups.CreateSenderKeyDistributionMessage(ctx, alice.addr, distID, alice.skStore, rand.Reader); err != nil {
		t.Fatalf("alice create skdm B: %v", err)
	}
	for i, text := range []string{"первое", "второе"} {
		skm, err := groups.Encrypt(ctx, alice.addr, distID, []byte(text), alice.skStore, rand.Reader)
		if err != nil {
			t.Fatalf("alice group encrypt %d: %v", i, err)
		}
		sendGroupText(sender, bot, llm, hist, cfg, chatID, base64.StdEncoding.EncodeToString(skm.Serialized()), int64(2+i))
	}
	if len(sender.keyRequests) != 0 {
		t.Fatalf("до SKDM key_request не нужен, got %v", sender.keyRequests)
	}

	// Повторно обрабатываем СТАРЫЙ SKDM(A): drain провалится, но ключ попросим
	// только один раз на цепочку B.
	sendGroupSkdm(t, sender, bot, llm, hist, cfg, alice, botAddr, chatID, skdmA, 5)
	if got := len(sender.keyRequests); got != 1 {
		t.Fatalf("ожидали ровно 1 key_request на цепочку, got %d (%v)", got, sender.keyRequests)
	}
	if llm.calls != 0 {
		t.Fatalf("LLM не должен вызываться для нерасшифрованных сообщений, got %d", llm.calls)
	}
}
