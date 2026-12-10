package main

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strconv"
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
	// SendMsgEncTo — адресная доставка кадра (поле `to`): нужна для SKDM,
	// который зашифрован 1:1 под конкретного получателя.
	SendMsgEncTo(chatID, clientMsgID, enc, payload, to string) error
	SendMsgEnc(chatID, clientMsgID, enc, payload string) error
	// SendKeyRequest просит собеседника переопубликовать pre-key bundle (E2E).
	SendKeyRequest(to string) error
	// ChatMembers — участники чата из auth_ok (для рассылки SKDM в группах).
	ChatMembers(chatID string) []string
	// ClientID — имя бота на сервере (чтобы не слать SKDM самому себе).
	ClientID() string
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

	// isGroup — чат с более чем двумя участниками (по составу из auth_ok).
	members := ws.ChatMembers(chatID)
	isGroup := len(members) > 2

	// E2E: расшифровываем входящее сообщение.
	switch enc {
	case "signal":
		if isGroup {
			// Групповой текст: base64 SenderKeyMessage от участника from.
			plain, err := sig.GroupDecrypt(from, chatID, payload)
			if err != nil {
				// ВАЖНО: libsignal-go для неизвестной цепочки отдаёт строку,
				// которая ТОЖЕ начинается с "no sender key state":
				//   groups: no sender key state for distribution <id>: unknown chain id <n>
				// Поэтому "unknown chain id" проверяем ПЕРВЫМ. Иначе каждое
				// сообщение «чужой» цепочки шлёт key_request, клиент сбрасывает
				// sender key, и рассинхрон повторяется бесконечно (ротация
				// ключей по кругу, а сообщения бот теряет).
				//
				// 1) "unknown chain id" — sender key отправителя есть, но это
				//    другая цепочка: отправитель ротировал ключ, а SKDM ещё в
				//    пути (или потерялся). Буферизуем сообщение на
				//    pendingGroupTTL: если SKDM придёт — расшифруем и ответим
				//    (drainPendingGroup), иначе выбросим с логом.
				// 2) "no sender key state" без chain id — ключа нет вообще
				//    (бот не получал SKDM, например после рестарта). Просим
				//    клиента пересоздать ключ: он сбросит sender keys и пришлёт
				//    свежий SKDM (key_request с кулдауном).
				if strings.Contains(err.Error(), "unknown chain id") {
					bufferPendingGroup(chatID, from, payload)
					return
				}
				if strings.Contains(err.Error(), "no sender key state") {
					log.Printf("group decrypt no key from=%s chat=%s, request key: %v", from, chatID, err)
					requestKey(ws, from)
					return
				}
				log.Printf("group decrypt skip from=%s chat=%s (stale sender key): %v", from, chatID, err)
				return
			}
			payload = plain
		} else {
			plain, err := sig.Decrypt(from, payload)
			if err != nil {
				log.Printf("decrypt error from=%s: %v", from, err)
				// Бот потерял сессию (например, после рестарта). Просим клиента
				// переопубликовать bundle и сбросить сессию с ботом (key_request):
				// следующее его сообщение установит новую сессию через X3DH.
				requestKey(ws, from)
				_ = ws.SendMsg(chatID, uuid.NewString(),
					"Не удалось расшифровать сообщение. Переотправьте, пожалуйста.")
				return
			}
			payload = plain
		}
	case "skdm":
		// SKDM приходит 1:1 кадром enc:"skdm" (payload зашифрован 1:1-сессией).
		// Расшифровываем 1:1 и сохраняем sender key отправителя для группы.
		skdmB64, err := sig.Decrypt(from, payload)
		if err != nil {
			// Бот stateless: после рестарта у него НОВЫЕ ключи, а клиент
			// шифрует SKDM через СТАРУЮ 1:1-сессию (старый bundle) → MAC fail
			// или "no session". Клиент сам об этом не узнаёт (в группе он не
			// видит ошибку расшифровки), поэтому шлём key_request: клиент
			// сбросит 1:1-сессию с ботом и переопубликует bundle, следующая
			// отправка SKDM пойдёт по свежему bundle и расшифруется.
			// (Раньше здесь был простой skip — из-за этого группа не
			// восстанавливалась без ручного «ОК» смены ключа в 1:1.)
			log.Printf("skdm decrypt failed from=%s, request key: %v", from, err)
			requestKey(ws, from)
			return
		}
		if err := sig.ProcessSkdm(from, chatID, skdmB64); err != nil {
			log.Printf("process skdm error from=%s chat=%s: %v", from, chatID, err)
			return
		}
		log.Printf("skdm processed from=%s chat=%s", from, chatID)
		// SKDM мог опоздать: досылаем отложенные сообщения этого отправителя,
		// которые пришли раньше своего sender key (unknown chain id).
		drainPendingGroup(ws, ds, sig, hist, cfg, chatID, from)
		return
	case "", "none":
		// Открытый текст (обратная совместимость).
	default:
		log.Printf("unknown enc=%q from=%s, игнорируем", enc, from)
		return
	}

	// sendReply отправляет ответ с учётом шифрования.
	//   - группа: рассылаем свой SKDM остальным участникам (кроме from),
	//     затем шифруем ответ своим sender key (enc:"signal");
	//   - 1:1: Encrypt (enc:"signal");
	//   - иначе: открытый текст.
	sendReply := func(text string) {
		if isGroup {
			sendGroupReply(ws, sig, cfg, chatID, text)
			return
		}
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

	reply := completeReply(ds, hist, cfg, chatID, from, payload)
	sendReply(reply)
	log.Printf("reply chat=%s len=%d", chatID, len(reply))
}

// Ограничения буфера отложенных групповых сообщений и защит от лавины
// key_request/SKDM.
const (
	// maxPendingGroup — сколько сообщений одного отправителя в одном чате
	// держим до прихода SKDM (дальше вытесняем самые старые).
	maxPendingGroup = 16
	// pendingGroupTTL — сколько ждём SKDM, прежде чем выбросить сообщение.
	pendingGroupTTL = 16 * time.Second
	// pendingSweepEvery — период фоновой чистки просроченных сообщений.
	pendingSweepEvery = 2 * time.Second
	// keyRequestCooldown — окно подавления повторных key_request клиенту.
	keyRequestCooldown = 3 * time.Second
	// skdmResendWindow — не пересылаем тот же SKDM участнику чаще, чем раз
	// в это окно (например, при ответах на пачку отложенных сообщений).
	skdmResendWindow = 2 * time.Second
)

// pendingGroupMsg — отложенное групповое сообщение (base64 payload) и время
// его получения.
type pendingGroupMsg struct {
	payload string
	at      time.Time
}

// skdmMark — последний отправленный участнику SKDM и время отправки.
type skdmMark struct {
	payload string
	at      time.Time
}

var (
	// keyReqLast — время последнего key_request по клиенту (кулдаун).
	keyReqMu   sync.Mutex
	keyReqLast = map[string]time.Time{}

	// chainReq — уже запрошенная цепочка по "chatID|from" (дедупликация).
	chainReqMu sync.Mutex
	chainReq   = map[string]uint32{}

	// pendingGroup — отложенные сообщения по "chatID|from".
	pendingMu    sync.Mutex
	pendingGroup = map[string][]pendingGroupMsg{}
	pendingOnce  sync.Once

	// skdmSeen — последний SKDM, отправленный участнику ("chatID|member").
	skdmMu   sync.Mutex
	skdmSeen = map[string]skdmMark{}
)

// pendingKey — ключ карт отложенных сообщений/отметок SKDM.
func pendingKey(chatID, from string) string { return chatID + "|" + from }

// requestKey просит клиента переопубликовать bundle и пересоздать сессии с
// ботом (key_request). Повторные запросы одному клиенту в течение
// keyRequestCooldown подавляются: каждый key_request заставляет клиента
// сбросить 1:1-сессию и пересоздать sender keys, поэтому лавина запросов на
// пачку «устаревших» пакетов в полёте ведёт к бесконечной ротации ключей.
func requestKey(ws msgSender, from string) {
	keyReqMu.Lock()
	last, ok := keyReqLast[from]
	if ok && time.Since(last) < keyRequestCooldown {
		keyReqMu.Unlock()
		log.Printf("key request to=%s suppressed (cooldown)", from)
		return
	}
	keyReqLast[from] = time.Now()
	keyReqMu.Unlock()
	_ = ws.SendKeyRequest(from)
}

// requestKeyOncePerChain шлёт key_request не чаще одного раза на конкретную
// чужую цепочку: защита от повторной отправки SKDM на тот же ключ.
func requestKeyOncePerChain(ws msgSender, chatID, from string, chainID uint32) {
	k := pendingKey(chatID, from)
	chainReqMu.Lock()
	if prev, ok := chainReq[k]; ok && prev == chainID {
		chainReqMu.Unlock()
		log.Printf("key request to=%s chat=%s chain=%d suppressed (already requested)", from, chatID, chainID)
		return
	}
	chainReq[k] = chainID
	chainReqMu.Unlock()
	requestKey(ws, from)
}

// errorChainID вытаскивает chain id из ошибки libsignal-go
// ("... : unknown chain id <n>").
func errorChainID(err error) (uint32, bool) {
	const marker = "unknown chain id "
	s := err.Error()
	i := strings.LastIndex(s, marker)
	if i < 0 {
		return 0, false
	}
	n, perr := strconv.ParseUint(strings.TrimSpace(s[i+len(marker):]), 10, 32)
	if perr != nil {
		return 0, false
	}
	return uint32(n), true
}

// bufferPendingGroup запоминает групповое сообщение, которое не удалось
// расшифровать из-за ротации sender key отправителя (unknown chain id).
// Сообщение расшифруется и попадёт в LLM после обработки SKDM
// (drainPendingGroup); если SKDM не придёт за pendingGroupTTL — выбросим.
func bufferPendingGroup(chatID, from, payload string) {
	pendingOnce.Do(func() {
		go func() {
			t := time.NewTicker(pendingSweepEvery)
			defer t.Stop()
			for now := range t.C {
				purgeExpiredPending(now)
			}
		}()
	})

	k := pendingKey(chatID, from)
	pendingMu.Lock()
	defer pendingMu.Unlock()
	q := append(pendingGroup[k], pendingGroupMsg{payload: payload, at: time.Now()})
	if len(q) > maxPendingGroup {
		q = q[len(q)-maxPendingGroup:]
	}
	pendingGroup[k] = q
	log.Printf("group msg buffered from=%s chat=%s (ждём SKDM), size=%d", from, chatID, len(q))
}

// purgeExpiredPending выбрасывает отложенные сообщения, не дождавшиеся SKDM
// за pendingGroupTTL, и чистит устаревшие отметки SKDM.
func purgeExpiredPending(now time.Time) {
	pendingMu.Lock()
	for k, q := range pendingGroup {
		alive := q[:0]
		dropped := 0
		for _, m := range q {
			if now.Sub(m.at) > pendingGroupTTL {
				dropped++
				continue
			}
			alive = append(alive, m)
		}
		if dropped > 0 {
			log.Printf("pending group msg dropped key=%s count=%d (SKDM не пришёл за %v)", k, dropped, pendingGroupTTL)
		}
		if len(alive) == 0 {
			delete(pendingGroup, k)
			continue
		}
		pendingGroup[k] = alive
	}
	pendingMu.Unlock()

	skdmMu.Lock()
	for k, m := range skdmSeen {
		if now.Sub(m.at) > 10*time.Minute {
			delete(skdmSeen, k)
		}
	}
	skdmMu.Unlock()
}

// drainPendingGroup расшифровывает и обрабатывает сообщения, отложенные до
// прихода SKDM отправителя. Ошибки отдельных сообщений не фатальны: если
// цепочка так и не сошлась — просим ключ один раз на эту цепочку.
func drainPendingGroup(ws msgSender, ds llmClient, sig *SignalManager, hist *History, cfg *Config, chatID, from string) {
	k := pendingKey(chatID, from)
	pendingMu.Lock()
	q := pendingGroup[k]
	delete(pendingGroup, k)
	pendingMu.Unlock()
	if len(q) == 0 {
		return
	}

	now := time.Now()
	for _, m := range q {
		if now.Sub(m.at) > pendingGroupTTL {
			log.Printf("pending group msg dropped from=%s chat=%s (SKDM не пришёл за %v)", from, chatID, pendingGroupTTL)
			continue
		}
		plain, err := sig.GroupDecrypt(from, chatID, m.payload)
		if err != nil {
			log.Printf("pending group decrypt failed from=%s chat=%s: %v", from, chatID, err)
			if chainID, ok := errorChainID(err); ok {
				requestKeyOncePerChain(ws, chatID, from, chainID)
			}
			continue
		}
		handleGroupPlain(ws, ds, sig, hist, cfg, chatID, from, plain)
	}
}

// sendGroupReply шифрует ответ sender key бота и отправляет в группу
// (enc:"signal"), предварительно разослав свой SKDM участникам.
func sendGroupReply(ws msgSender, sig *SignalManager, cfg *Config, chatID, text string) {
	broadcastGroupSkdm(ws, sig, cfg, chatID)
	encPayload, err := sig.GroupEncrypt(chatID, text)
	if err != nil {
		log.Printf("group encrypt error chat=%s: %v", chatID, err)
		_ = ws.SendMsg(chatID, uuid.NewString(), text)
		return
	}
	_ = ws.SendMsgEnc(chatID, uuid.NewString(), "signal", encPayload)
}

// handleGroupPlain обрабатывает уже расшифрованный групповой текст (в том
// числе отложенный до прихода SKDM) и отвечает в группу.
func handleGroupPlain(ws msgSender, ds llmClient, sig *SignalManager, hist *History, cfg *Config, chatID, from, plain string) {
	if strings.TrimSpace(plain) == "/reset" {
		hist.Reset(chatID)
		sendGroupReply(ws, sig, cfg, chatID, "Контекст очищен. Начнём сначала.")
		return
	}
	reply := completeReply(ds, hist, cfg, chatID, from, plain)
	sendGroupReply(ws, sig, cfg, chatID, reply)
	log.Printf("reply (buffered) chat=%s from=%s len=%d", chatID, from, len(reply))
}

// completeReply добавляет сообщение в историю, при необходимости подмешивает
// результаты веб-поиска, спрашивает LLM и возвращает текст ответа (при ошибке
// — короткое сообщение об ошибке).
func completeReply(ds llmClient, hist *History, cfg *Config, chatID, from, plain string) string {
	var searchContext string
	if cfg.WebSearchEnabled {
		ctxSearch, cancelSearch := context.WithTimeout(context.Background(), time.Duration(cfg.RequestTimeoutSec)*time.Second)
		results, err := ds.Search(ctxSearch, plain, 3)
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

	messages := hist.AppendAndBuild(chatID, plain)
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
		return fmt.Sprintf("Не могу ответить: %v", err)
	}
	hist.AppendAssistant(chatID, reply)
	return reply
}

// skdmAlreadySent сообщает, что этот же SKDM уже уходил участнику member в
// пределах skdmResendWindow (повторная рассылка на тот же ключ не нужна).
func skdmAlreadySent(chatID, member, payload string) bool {
	skdmMu.Lock()
	defer skdmMu.Unlock()
	m, ok := skdmSeen[pendingKey(chatID, member)]
	return ok && m.payload == payload && time.Since(m.at) < skdmResendWindow
}

// markSkdmSent запоминает успешную отправку SKDM участнику.
func markSkdmSent(chatID, member, payload string) {
	skdmMu.Lock()
	defer skdmMu.Unlock()
	skdmSeen[pendingKey(chatID, member)] = skdmMark{payload: payload, at: time.Now()}
}

// broadcastGroupSkdm рассылает свой SKDM ВСЕМ участникам группы, кроме
// самого бота (включая отправителя from — он тоже должен получить ключ
// бота, чтобы читать ответы бота в группе). SKDM шифруется 1:1 (enc:"skdm").
//
// Если с участником ещё нет 1:1 сессии (бот с ним не переписывался), бот
// скачивает его pre-key bundle (GET /keys/{id}) и устанавливает сессию
// через X3DH/PQXDH (EncryptWithBundle). Ошибки доставки отдельному
// участнику не блокируют ответ: он получит сообщение как pending_key.
func broadcastGroupSkdm(ws msgSender, sig *SignalManager, cfg *Config, chatID string) {
	members := ws.ChatMembers(chatID)
	if len(members) == 0 {
		return
	}

	skdmB64, err := sig.CreateSkdm(chatID)
	if err != nil {
		log.Printf("create skdm chat=%s: %v", chatID, err)
		return
	}

	httpBase := wsURLToHTTP(cfg.WsURL)
	self := ws.ClientID()
	for _, member := range members {
		if member == "" || member == self {
			continue
		}
		// Дедупликация: этот же SKDM этому участнику уже уходил недавно
		// (например, при ответе на пачку отложенных сообщений) — не шлём
		// повторно на тот же ключ.
		if skdmAlreadySent(chatID, member, skdmB64) {
			log.Printf("skdm to=%s chat=%s skipped (already sent)", member, chatID)
			continue
		}
		payload, err := sig.Encrypt(member, skdmB64)
		if err != nil {
			// Нет сессии — скачиваем bundle участника и устанавливаем сессию.
			bundle, ferr := sig.FetchBundle(httpBase, cfg.Token, member)
			if ferr != nil {
				log.Printf("skdm fetch bundle to=%s chat=%s: %v", member, chatID, ferr)
				continue
			}
			payload, err = sig.EncryptWithBundle(member, skdmB64, bundle)
			if err != nil {
				log.Printf("skdm encrypt with bundle to=%s chat=%s: %v", member, chatID, err)
				continue
			}
		}
		if err := ws.SendMsgEncTo(chatID, uuid.NewString(), "skdm", payload, member); err != nil {
			log.Printf("skdm send to=%s chat=%s: %v", member, chatID, err)
			continue
		}
		markSkdmSent(chatID, member, skdmB64)
	}
}
