package main

import (
	"adaptix-extender-host/internal/extender"
	"adaptix-extender-host/internal/ipc"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ipcURI := flag.String("ipc", "", "IPC endpoint URI (unix:///... or tcp://127.0.0.1:PORT)")
	listenerDir := flag.String("listener-dir", "data/listener", "Listener data directory")
	flag.Parse()

	if *ipcURI == "" {
		log.Fatal("missing --ipc endpoint")
	}

	host := extender.NewHost(*listenerDir)
	sess, err := ipc.Dial(*ipcURI, host)
	if err != nil {
		log.Fatalf("connect to Rust core %s failed: %v", *ipcURI, err)
	}
	host.AttachSession(sess)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sess.Done():
		log.Println("IPC session closed; exiting sidecar")
	case sig := <-sigCh:
		log.Printf("Received signal %v; closing sidecar", sig)
		sess.Close()
	}
}
