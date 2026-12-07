package main

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
)

type History struct {
	mu     sync.Mutex
	byChat map[string][]ChatMessage
	max    int
	system string
}

func NewHistory(max int, system string) *History {
	return &History{
		byChat: make(map[string][]ChatMessage),
		max:    max,
		system: system,
	}
}

func (h *History) AppendAndBuild(chatID, userMsg string) []ChatMessage {
	h.mu.Lock()
	defer h.mu.Unlock()

	hist := h.byChat[chatID]
	hist = append(hist, ChatMessage{Role: "user", Content: userMsg})
	if len(hist) > h.max {
		hist = hist[len(hist)-h.max:]
	}
	h.byChat[chatID] = hist

	out := make([]ChatMessage, 0, len(hist)+1)
	if h.system != "" {
		out = append(out, ChatMessage{Role: "system", Content: h.system})
	}
	out = append(out, hist...)
	return out
}

func (h *History) AppendAssistant(chatID, text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	hist := h.byChat[chatID]
	hist = append(hist, ChatMessage{Role: "assistant", Content: text})
	if len(hist) > h.max {
		hist = hist[len(hist)-h.max:]
	}
	h.byChat[chatID] = hist
}

func (h *History) Reset(chatID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.byChat, chatID)
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	cfgPath := "config.json"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ds := NewDeepSeekClient(cfg.DeepSeekAPIKey, cfg.DeepSeekBaseURL, cfg.Model, cfg.RequestTimeoutSec)
	hist := NewHistory(cfg.MemoryMessages, cfg.SystemPrompt)

	// E2E: менеджер ключей бота (clientID = "DeepSeek").
	sig, err := NewSignalManager("DeepSeek")
	if err != nil {
		log.Fatalf("signal: %v", err)
	}
	httpBase := wsURLToHTTP(cfg.WsURL)

	ws := NewWsClient(cfg.WsURL, cfg.Token)
	ws.SetOnMsg(func(frame map[string]any) {
		handleMsg(ws, ds, sig, hist, cfg, frame)
	})
	// После auth_ok публикуем свой pre-key bundle (E2E).
	ws.SetOnConnected(func() {
		if err := sig.PublishBundle(httpBase, cfg.Token); err != nil {
			log.Printf("publish bundle: %v", err)
		}
	})
	// Собеседник просит переопубликовать bundle: сбрасываем сессию с ним
	// (следующее сообщение установит новую через X3DH) и публикуем заново.
	ws.SetOnKeyRequest(func(from string) {
		if err := sig.DeleteSession(from); err != nil {
			log.Printf("delete session %s: %v", from, err)
		}
		if err := sig.PublishBundle(httpBase, cfg.Token); err != nil {
			log.Printf("republish bundle: %v", err)
		}
	})
	ws.SetOnDisconnected(func() {
		go reconnectLoop(ws)
	})

	if err := ws.Connect(); err != nil {
		log.Fatalf("connect: %v", err)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Println("shutting down...")
	ws.Close()
}

// wsURLToHTTP превращает ws(s)://host:port/path в http(s)://host:port
// (для POST /keys). Путь отбрасывается.
func wsURLToHTTP(wsURL string) string {
	u, err := url.Parse(wsURL)
	if err != nil {
		return wsURL
	}
	scheme := "http"
	if u.Scheme == "wss" {
		scheme = "https"
	}
	return scheme + "://" + u.Host
}

func reconnectLoop(ws *WsClient) {
	attempt := 0
	for {
		attempt++
		sec := 1 << (attempt - 1)
		if sec > 32 {
			sec = 32
		}
		delay := time.Duration(sec) * time.Second
		log.Printf("reconnect in %v (attempt %d)", delay, attempt)
		time.Sleep(delay)
		if ws.IsConnected() {
			return
		}
		if err := ws.Connect(); err != nil {
			log.Printf("reconnect failed: %v", err)
			continue
		}
		log.Printf("reconnected")
		return
	}
}

// msgSender — минимальный интерфейс отправки кадров (реализует *WsClient).
type msgSender interface {
	SendAck(chatID string, seq int64) error
	SendMsg(chatID, clientMsgID, payload string) error
	SendMsgEnc(chatID, clientMsgID, enc, payload string) error
}

// llmClient — минимальный интерфейс LLM (реализует *DeepSeekClient).
type llmClient interface {
	Complete(ctx context.Context, user string, messages []ChatMessage) (string, error)
	Search(ctx context.Context, query string, count int) ([]SearchResult, error)
}

func handleMsg(ws msgSender, ds llmClient, sig *SignalManager, hist *History, cfg *Config, frame map[string]any) {
	chatID, _ := frame["chat_id"].(string)
	from, _ := frame["from"].(string)
	payload, _ := frame["payload"].(string)
	enc, _ := frame["enc"].(string)
	seqF, _ := frame["seq"].(float64)
	seq := int64(seqF)

	if chatID == "" || from == "" || payload == "" {
		return
	}

	_ = ws.SendAck(chatID, seq)

	log.Printf("msg chat=%s from=%s seq=%d enc=%q payload=%q", chatID, from, seq, enc, truncate(payload, 80))

	// E2E: расшифровываем входящее сообщение.
	switch enc {
	case "signal":
		plain, err := sig.Decrypt(from, payload)
		if err != nil {
			log.Printf("decrypt error from=%s: %v", from, err)
			// Просим клиента переотправить (запустит X3DH заново).
			_ = ws.SendMsg(chatID, uuid.NewString(),
				"Не удалось расшифровать сообщение. Переотправьте, пожалуйста.")
			return
		}
		payload = plain
	case "skdm":
		// Групповые sender keys бот пока не поддерживает.
		log.Printf("skdm from=%s: группы не поддерживаются", from)
		return
	case "", "none":
		// Открытый текст (обратная совместимость).
	default:
		log.Printf("unknown enc=%q from=%s, игнорируем", enc, from)
		return
	}

	// sendReply отправляет ответ с учётом шифрования (enc:"signal" → Encrypt).
	sendReply := func(text string) {
		if enc == "signal" {
			encPayload, err := sig.Encrypt(from, text)
			if err != nil {
				log.Printf("encrypt error to=%s: %v", from, err)
				// Fallback: открытым текстом, чтобы не терять ответ.
				_ = ws.SendMsg(chatID, uuid.NewString(), text)
				return
			}
			_ = ws.SendMsgEnc(chatID, uuid.NewString(), "signal", encPayload)
			return
		}
		_ = ws.SendMsg(chatID, uuid.NewString(), text)
	}

	if strings.TrimSpace(payload) == "/reset" {
		hist.Reset(chatID)
		sendReply("Контекст очищен. Начнём сначала.")
		return
	}

	var searchContext string
	if cfg.WebSearchEnabled {
		ctxSearch, cancelSearch := context.WithTimeout(context.Background(), time.Duration(cfg.RequestTimeoutSec)*time.Second)
		results, err := ds.Search(ctxSearch, payload, 3)
		cancelSearch()
		if err != nil {
			log.Printf("search error: %v", err)
		} else if len(results) > 0 {
			var b strings.Builder
			b.WriteString("Результаты веб-поиска (используй для ответа):\n")
			for i, r := range results {
				b.WriteString(fmt.Sprintf("%d. %s\n   %s\n   %s\n", i+1, r.Title, r.URL, r.Summary))
			}
			searchContext = b.String()
		}
	}

	messages := hist.AppendAndBuild(chatID, payload)
	if searchContext != "" {
		withSearch := make([]ChatMessage, 0, len(messages)+1)
		if len(messages) > 0 && messages[0].Role == "system" {
			withSearch = append(withSearch, messages[0])
			withSearch = append(withSearch, ChatMessage{Role: "system", Content: searchContext})
			withSearch = append(withSearch, messages[1:]...)
		} else {
			withSearch = append(withSearch, ChatMessage{Role: "system", Content: searchContext})
			withSearch = append(withSearch, messages...)
		}
		messages = withSearch
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.RequestTimeoutSec)*time.Second)
	defer cancel()

	reply, err := ds.Complete(ctx, from, messages)
	if err != nil {
		log.Printf("deepseek error: %v", err)
		sendReply(fmt.Sprintf("Не могу ответить: %v", err))
		return
	}

	hist.AppendAssistant(chatID, reply)
	sendReply(reply)
	log.Printf("reply chat=%s len=%d", chatID, len(reply))
}
