module github.com/alkem-io/cleverbase-sdk/bindings/go

go 1.22

require github.com/fxamacker/cbor/v2 v2.9.2

require github.com/x448/float16 v0.8.4 // indirect

retract (
	v0.3.4 // Bundled native archives contain LTO sections rejected by Go 1.27.
	v0.3.3 // The release was cancelled before its matching native libraries were published.
)
