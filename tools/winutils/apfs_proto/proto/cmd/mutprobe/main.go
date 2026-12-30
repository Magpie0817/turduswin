package main

import (
	"fmt"
	"os"
	"time"

	apfs "github.com/go-filesystems/apfs"
)

func main() {
	path := `D:/Dev/apfs_research/rootfs12_apfs.bin`
	payload := []byte("imagxhci apfs write probe 2026-12-30\n")

	c, err := apfs.OpenContainerRW(path)
	if err != nil {
		fmt.Println("open rw err:", err)
		return
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		fmt.Println("open volume err:", err)
		return
	}
	fmt.Println("volume:", v.Name())
	t0 := time.Now()
	oid, err := v.CreateFile(2, "imagxhci_probe.txt", payload)
	if err != nil {
		fmt.Println("CreateFile err:", err)
		c.Close()
		return
	}
	fmt.Printf("CreateFile ok oid=%d in %v\n", oid, time.Since(t0))
	t0 = time.Now()
	if err := c.Commit(); err != nil {
		fmt.Println("Commit err:", err)
		c.Close()
		return
	}
	fmt.Printf("Commit ok in %v\n", time.Since(t0))
	if err := c.Close(); err != nil {
		fmt.Println("Close err:", err)
	}

	c2, err := apfs.OpenContainer(path)
	if err != nil {
		fmt.Println("reopen ro err:", err)
		return
	}
	defer c2.Close()
	v2, err := c2.OpenVolume(0)
	if err != nil {
		fmt.Println("reopen volume err:", err)
		return
	}
	inodes, err := v2.ListInodes()
	if err != nil {
		fmt.Println("ListInodes err:", err)
		return
	}
	for _, in := range inodes {
		if in.Name == "imagxhci_probe.txt" {
			data, rerr := v2.ReadFile(in)
			fmt.Printf("verified inode id=%d parent=%d size=%d data=%q err=%v\n", in.ID, in.ParentID, in.Size, string(data), rerr)
			os.Exit(0)
		}
	}
	fmt.Println("probe file not found after reopen")
}
