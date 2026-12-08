package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Device struct {
	IP       string   `json:"ip"`
	MAC      string   `json:"mac"`
	Vendor   string   `json:"vendor,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	Services []string `json:"services,omitempty"`
	Label    string   `json:"label,omitempty"`
	IsRandom bool     `json:"is_random"`
	IsNew    bool     `json:"-"`
}

type KnownStore struct {
	Devices map[string]Device `json:"devices"`
}

type DevicesAudit struct {
	Devices      []Device `json:"devices"`
	HasKnownFile bool     `json:"has_known_file"`
	NewCount     int      `json:"new_count"`
}

var (
	ouiMu    sync.Mutex
	ouiCache = map[string]string{}
)

func ouiCachePath() string {
	return resolvePath("oui_cache.json")
}

func loadOUICache() {
	ouiMu.Lock()
	defer ouiMu.Unlock()
	if len(ouiCache) > 0 {
		return
	}
	if data, err := os.ReadFile(ouiCachePath()); err == nil {
		_ = json.Unmarshal(data, &ouiCache)
	}
}

func saveOUICache() {
	ouiMu.Lock()
	data, err := json.MarshalIndent(ouiCache, "", "  ")
	ouiMu.Unlock()
	if err == nil {
		_ = os.WriteFile(ouiCachePath(), data, 0644)
	}
}

func runDevicesAudit(localIP, knownPath string, save bool) DevicesAudit {
	if localIP == "" {
		return DevicesAudit{}
	}
	devices := scanSubnetDevices(localIP)

	store := loadKnownStore(knownPath)
	hasKnown := len(store.Devices) > 0

	if save {
		for _, d := range devices {
			if existing, ok := store.Devices[d.MAC]; ok && existing.Label != "" {
				d.Label = existing.Label
			}
			store.Devices[d.MAC] = d
		}
		if saveKnownStore(knownPath, store) == nil {
			fmt.Printf("    [OK] Guardados %d dispositivos de confianza en %s\n", len(store.Devices), filepath.Base(knownPath))
		}
		hasKnown = true
	}

	newCount := 0
	for i := range devices {
		d := &devices[i]
		if known, ok := store.Devices[d.MAC]; ok {
			if known.Label != "" {
				d.Label = known.Label
			}
		} else if hasKnown {
			d.IsNew = true
			newCount++
		}
	}

	return DevicesAudit{
		Devices:      devices,
		HasKnownFile: hasKnown,
		NewCount:     newCount,
	}
}

func scanSubnetDevices(localIP string) []Device {
	loadOUICache()
	ip := net.ParseIP(localIP).To4()
	prefix := fmt.Sprintf("%d.%d.%d.", ip[0], ip[1], ip[2])

	// Barrido híbrido: ping + TCP knock en puertos comunes para despertar celulares/TVs
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i := 1; i <= 254; i++ {
		target := prefix + strconv.Itoa(i)
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, _ = pingOnce(t, 250)
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(t, "62078"), 150*time.Millisecond)
			if err == nil {
				conn.Close()
			}
		}(target)
	}
	wg.Wait()

	devices := getARPTable(prefix)

	// Resolver hostname, fabricante OUI vía API (+ caché) y servicios LAN en paralelo
	var probeWg sync.WaitGroup
	for idx := range devices {
		probeWg.Add(1)
		go func(i int) {
			defer probeWg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			if names, err := net.DefaultResolver.LookupAddr(ctx, devices[i].IP); err == nil && len(names) > 0 {
				devices[i].Hostname = strings.TrimSuffix(names[0], ".")
			}
			cancel()
			devices[i].Vendor = lookupVendor(devices[i].MAC, devices[i].IsRandom)
			devices[i].Services = probeLANServices(devices[i].IP)
		}(idx)
	}
	probeWg.Wait()
	saveOUICache()

	sort.Slice(devices, func(i, j int) bool {
		return ipLastOctet(devices[i].IP) < ipLastOctet(devices[j].IP)
	})
	return devices
}

func probeLANServices(ip string) []string {
	ports := []struct {
		port string
		name string
	}{
		{"80", "HTTP"},
		{"443", "HTTPS"},
		{"8060", "Roku"},
		{"8008", "Cast/TV"},
		{"8009", "Cast"},
		{"554", "RTSP-Cam"},
		{"445", "SMB"},
		{"22", "SSH"},
		{"62078", "iPhone/iOS"},
	}
	var found []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, p := range ports {
		wg.Add(1)
		go func(port, name string) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), 220*time.Millisecond)
			if err == nil {
				c.Close()
				mu.Lock()
				found = append(found, name)
				mu.Unlock()
			}
		}(p.port, p.name)
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

func normalizeMAC(mac string) string {
	clean := strings.ToLower(strings.TrimSpace(mac))
	clean = strings.ReplaceAll(clean, "-", ":")
	return clean
}

// lookupVendor consulta el fabricante dinámicamente por OUI (primeros 6 hex) usando
// caché local + APIs públicas (maclookup.app y macvendors.com como respaldo).
func lookupVendor(mac string, isRandom bool) string {
	if isRandom {
		return "MAC aleatoria (Móvil/PC)"
	}
	norm := normalizeMAC(mac)
	if len(norm) < 8 {
		return "Desconocido"
	}
	oui := norm[:8] // ej. "94:b3:f7"

	loadOUICache()
	ouiMu.Lock()
	cached, ok := ouiCache[oui]
	ouiMu.Unlock()
	if ok && cached != "" {
		return cached
	}

	vendor := queryOUIAPI(oui)
	if vendor != "" {
		ouiMu.Lock()
		ouiCache[oui] = vendor
		ouiMu.Unlock()
		return vendor
	}
	return "Desconocido"
}

func queryOUIAPI(oui string) string {
	ouiHex := strings.ReplaceAll(oui, ":", "")
	client := &http.Client{Timeout: 2500 * time.Millisecond}

	// 1. API maclookup.app (devuelve nombre de empresa en texto plano)
	if resp, err := client.Get("https://api.maclookup.app/v2/macs/" + ouiHex + "/company/name"); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		txt := strings.TrimSpace(string(body))
		if resp.StatusCode == http.StatusOK && txt != "" && !strings.EqualFold(txt, "*NO COMPANY*") && !strings.EqualFold(txt, "*PRIVATE*") {
			return txt
		}
	}

	// 2. Respaldo: macvendors.com
	if resp, err := client.Get("https://api.macvendors.com/" + oui); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		txt := strings.TrimSpace(string(body))
		if resp.StatusCode == http.StatusOK && txt != "" && !strings.Contains(strings.ToLower(txt), "not found") {
			return txt
		}
	}
	return ""
}

func isLocallyAdministeredMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	ch := strings.ToLower(string(mac[1]))
	return ch == "2" || ch == "6" || ch == "a" || ch == "e"
}

func ipLastOctet(ip string) int {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return 0
	}
	n, _ := strconv.Atoi(parts[3])
	return n
}

func loadKnownStore(path string) KnownStore {
	store := KnownStore{Devices: map[string]Device{}}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &store)
		if store.Devices == nil {
			store.Devices = map[string]Device{}
		}
	}
	return store
}

func saveKnownStore(path string, store KnownStore) error {
	out, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0644)
}

func printDevicesAudit(a DevicesAudit) {
	fmt.Println("[6] INVENTARIO DE DISPOSITIVOS Y DETECCIÓN DE INTRUSOS")
	if len(a.Devices) == 0 {
		fmt.Println("    No se detectaron dispositivos.\n")
		return
	}
	for _, d := range a.Devices {
		status := ""
		if d.IsNew {
			status = "[NUEVO/INTRUSO?] "
		} else if d.Label != "" {
			status = "[" + d.Label + "] "
		}
		svc := "-"
		if len(d.Services) > 0 {
			svc = strings.Join(d.Services, ",")
		}
		name := d.Hostname
		if name == "" {
			name = d.Vendor
		}
		fmt.Printf("    %-14s | %-17s | %-26s | Servicios: %s %s\n",
			d.IP, d.MAC, truncate(name, 26), svc, status)
	}
	fmt.Printf("\n    Total activos: %d", len(a.Devices))
	if a.HasKnownFile {
		if a.NewCount > 0 {
			fmt.Printf(" | ALERTA: %d dispositivo(s) nuevo(s) no registrado(s)\n\n", a.NewCount)
		} else {
			fmt.Println(" | Todos los dispositivos coinciden con tu lista conocida.")
		}
	} else {
		fmt.Println(" | Tip: ejecuta con '-save' para guardar tu lista base.\n")
	}
}
