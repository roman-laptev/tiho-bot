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
	"testing"

	"github.com/cwbudde/libsignal-go/address"
)

// fakeSender — фейковый msgSender: собирает отправленные кадры.
type fakeSender struct {
	acks    []int64
	msgs    []sentMsg
	encMsgs []sentMsg
}

type sentMsg struct {
	chatID  string
	enc     string
	payload string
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

// fakeLLM — фейковый llmClient: запоминает, что пришло, и возвращает ответ.
type fakeLLM struct {
	gotUser string
	gotMsgs []ChatMessage
	reply   string
}

func (f *fakeLLM) Complete(_ context.Context, user string, messages []ChatMessage) (string, error) {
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
