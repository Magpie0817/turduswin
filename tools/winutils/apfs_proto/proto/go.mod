module apfsproto

go 1.27.5

require github.com/go-filesystems/apfs v0.8.13

require (
	github.com/go-compressions/lzfse v0.6.0 // indirect
	github.com/go-encryptions/kdfbudget v0.1.0 // indirect
	github.com/go-encryptions/xts v0.3.2 // indirect
	github.com/go-fde/apfs v0.5.1 // indirect
	github.com/go-filesystems/interface v0.6.0 // indirect
	github.com/go-simd/adler32 v0.3.0 // indirect
	github.com/go-volumes/gpt v0.3.1 // indirect
	github.com/go-volumes/safeio v0.1.1 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/go-filesystems/apfs => ../mod_apfs/github.com/go-filesystems/apfs@v0.8.13
