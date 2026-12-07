module messenger-bot

go 1.26

require (
	github.com/google/uuid v1.6.0
	github.com/gorilla/websocket v1.5.3
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/cloudflare/circl v1.6.4 // indirect
	github.com/cwbudde/libsignal-go v0.7.1-cw.6
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

// Локальная копия libsignal-go с патчем: Kyber1024 заменён на ML-KEM-1024
// (FIPS 203) для совместимости с клиентом libsignal 9.x (Rust libsignal
// v0.107.0 использует libcrux-ml-kem под тегом 0x08).
replace github.com/cwbudde/libsignal-go => ./internal/libs/libsignal-go
