package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
)

//go:embed ui/index.html
var uiFS embed.FS

func startGUI(port int, knownPath string) {
	hideConsole()
	var mu sync.Mutex
	var latest *FullReport

	mux := http.NewServeMux()
	sub, _ := fs.Sub(uiFS, "ui")
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		withSpeed := r.URL.Query().Get("speed") != "false"
		rep := executeFullAudit(withSpeed, knownPath, false)
		latest = &rep

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rep)
	})

	mux.HandleFunc("/api/audit/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		var sseMu sync.Mutex
		emit := func(event string, payload any) {
			data, err := json.Marshal(payload)
			if err != nil {
				return
			}
			sseMu.Lock()
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
			flusher.Flush()
			sseMu.Unlock()
		}

		withSpeed := r.URL.Query().Get("speed") != "false"
		rep := executeStreamingAudit(withSpeed, knownPath, false, emit)
		latest = &rep
	})

	mux.HandleFunc("/api/devices/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		var body struct {
			Labels map[string]string `json:"labels"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		store := loadKnownStore(knownPath)
		if latest != nil {
			for _, d := range latest.Devices.Devices {
				if lbl, ok := body.Labels[d.MAC]; ok && lbl != "" {
					d.Label = lbl
				} else if existing, ok := store.Devices[d.MAC]; ok && existing.Label != "" {
					d.Label = existing.Label
				}
				store.Devices[d.MAC] = d
			}
		}
		if err := saveKnownStore(knownPath, store); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/devices/label", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		var body struct {
			MAC   string `json:"mac"`
			Label string `json:"label"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		store := loadKnownStore(knownPath)
		d := store.Devices[body.MAC]
		d.MAC = body.MAC
		d.Label = body.Label
		store.Devices[body.MAC] = d
		_ = saveKnownStore(knownPath, store)
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/dns/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		var body struct {
			Mode    string   `json:"mode"`
			Servers []string `json:"servers"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _, ifaceName, _ := getNetworkTopology()
		if err := applySystemDNS(ifaceName, body.Mode, body.Servers); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/mac", func(w http.ResponseWriter, r *http.Request) {
		q := normalizeMAC(r.URL.Query().Get("q"))
		if len(q) < 8 {
			http.Error(w, "MAC inválida", http.StatusBadRequest)
			return
		}
		isRand := isLocallyAdministeredMAC(q)
		vendor := lookupVendor(q, isRand)
		saveOUICache()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"mac":       q,
			"vendor":    vendor,
			"is_random": isRand,
		})
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("[!] Error iniciando GUI en %s: %v\n", addr, err)
		return
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d", actualPort)

	fmt.Printf("NetAudit GUI activa en %s (presiona Ctrl+C para cerrar)\n", url)
	openAppWindow(url)

	if err := http.Serve(ln, mux); err != nil {
		fmt.Printf("[!] Servidor detenido: %v\n", err)
	}
}

func openAppWindow(url string) {
	if runtime.GOOS == "windows" {
		candidates := []string{
			filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
		}
		for _, bin := range candidates {
			if _, err := os.Stat(bin); err == nil {
				_ = exec.Command(bin, "--app="+url, "--window-size=1220,860").Start()
				return
			}
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		return
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("open", url).Start()
		return
	}
	_ = exec.Command("xdg-open", url).Start()
}
