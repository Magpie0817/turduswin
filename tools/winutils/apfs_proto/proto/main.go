package main

import (
	"bytes"
	"fmt"
	"os"

	apfs "github.com/go-filesystems/apfs"
)

func must(err error) {
	if err != nil {
		fmt.Println("ERR:", err)
		os.Exit(1)
	}
}

func main() {
	path := "test_apfs.img"
	os.Remove(path)
	os.Remove(path + ".bak")

	const size = 64 << 20 // 64 MiB: must stay <= 128 MiB single-chunk limit
	// FormatContainer requires the target file to already exist
	if f, err := os.Create(path); err != nil {
		must(err)
	} else {
		f.Close()
	}
	must(apfs.FormatContainer(path, size, "WinProto"))
	st, _ := os.Stat(path)
	fmt.Printf("[1] formatted %s: %d bytes\n", path, st.Size())

	c, err := apfs.OpenContainerRW(path)
	must(err)
	v, err := c.OpenVolume(0)
	must(err)
	fmt.Println("[2] volume:", v.Name())

	// root OID used by tests is 1 (synthetic root) for freshly formatted volume
	oid, err := v.CreateFile(1, "hello.txt", []byte("hello apfs on windows"))
	must(err)
	fmt.Println("[3] CreateFile hello.txt oid =", oid)

	dirOID, err := v.CreateDirectory(1, "subdir", 0o755)
	must(err)
	fmt.Println("[4] CreateDirectory subdir oid =", dirOID)
	nestedOID, err := v.CreateFile(dirOID, "nested.txt", []byte("nested payload 1234567890"))
	must(err)
	fmt.Println("[5] CreateFile subdir/nested.txt oid =", nestedOID)

	must(v.SetXAttr(oid, "com.imagxhci.test", []byte{0xde, 0xad, 0xbe, 0xef}))
	fmt.Println("[6] SetXAttr ok")

	// overwrite with a much larger file (needs allocation)
	big := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	must(v.OverwriteFile(oid, big))
	fmt.Println("[7] OverwriteFile hello.txt ->", len(big), "bytes")

	must(c.Commit())
	fmt.Println("[8] Commit ok")

	// Grow inside the single-chunk regime
	fmt.Println("[9a] Grow to 120MiB:", c.Grow(120<<20))
	fmt.Println("[9b] Grow to 200MiB (expect unsupported):", c.Grow(200<<20))
	must(c.Commit())
	fmt.Println("[10] Commit after grow ok")
	must(c.Close())

	// reopen read-only and verify
	c2, err := apfs.OpenContainer(path)
	must(err)
	defer c2.Close()
	vs := c2.Volumes()
	fmt.Printf("[11] reopen: %d volume(s): %+v\n", len(vs), vs)
	v2, err := c2.OpenVolume(0)
	must(err)
	inodes, err := v2.ListInodes()
	must(err)
	fmt.Printf("[12] %d inode(s):\n", len(inodes))
	for _, in := range inodes {
		fmt.Printf("     id=%d parent=%d dir=%v mode=%o size=%d name=%q\n",
			in.ID, in.ParentID, in.IsDir, in.Mode, in.Size, in.Name)
		if in.Name == "hello.txt" {
			data, err := v2.ReadFile(in)
			must(err)
			fmt.Printf("     -> ReadFile hello.txt len=%d match=%v\n", len(data), bytes.Equal(data, big))
		}
	}
	fmt.Printf("[13] image size now: %d bytes\n", func() int64 { s, _ := os.Stat(path); return s.Size() }())
}
