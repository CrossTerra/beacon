module github.com/CrossTerra/beacon

go 1.24.3

replace github.com/tobischo/gokeepasslib/v3 => ./third_party/gokeepasslib

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/chromedp/cdproto v0.0.0-20250403032234-65de8f5d025b
	github.com/chromedp/chromedp v0.13.6
	github.com/fxamacker/cbor/v2 v2.9.0
	github.com/go-webauthn/webauthn v0.13.4
	github.com/godbus/dbus/v5 v5.2.2
	github.com/tobischo/gokeepasslib/v3 v3.6.1
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/sys v0.34.0
)

require (
	github.com/chromedp/sysutil v1.1.0 // indirect
	github.com/go-json-experiment/json v0.0.0-20250211171154-1ae217ad3535 // indirect
	github.com/go-webauthn/x v0.1.23 // indirect
	github.com/gobwas/httphead v0.1.0 // indirect
	github.com/gobwas/pool v0.2.1 // indirect
	github.com/gobwas/ws v1.4.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.2.3 // indirect
	github.com/google/go-tpm v0.9.5 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/tobischo/argon2 v0.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.40.0 // indirect
)
