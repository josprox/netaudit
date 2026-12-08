package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

var ouiPrefixes = map[string]string{
	"48:96:d9": "ZTE (Router/ONT)",
	"94:b3:f7": "Roku",
	"50:e4:78": "Xiaomi / MiTV",
	"e8:d8:7e": "LG / Smart TV",
	"2c:3b:70": "AzureWave / MediaTek",
	"a8:4f:a4": "IoT / Smart Device",
	"dc:a6:32": "Raspberry Pi",
	"b8:27:eb": "Raspberry Pi",
	"e4:5f:01": "Raspberry Pi",
	"3c:22:fb": "Apple",
	"f0:18:98": "Apple",
	"28:cf:e9": "Apple",
	"bc:92:6b": "Apple",
	"00:1a:11": "Google",
	"f4:f5:d8": "Google / Chromecast",
	"44:07:0b": "Google",
	"30:fd:38": "Google",
	"b4:7c:9c": "Amazon",
	"fc:65:de": "Amazon Echo/FireTV",
	"68:54:fd": "Amazon",
	"74:c2:46": "Amazon",
	"50:dc:e7": "Amazon",
	"24:6f:28": "Espressif (IoT)",
	"7c:9e:bd": "Espressif (IoT)",
	"c8:c9:a3": "Espressif (IoT)",
	"50:c7:bf": "TP-Link",
	"b0:be:76": "TP-Link",
	"e8:94:f6": "TP-Link",
	"00:50:56": "VMware",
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
			cmd := exec.Command("ping", "-n", "1", "-w", "250", t)
			hideChildWindow(cmd)
			_ = cmd.Run()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(t, "62078"), 150*time.Millisecond)
			if err == nil {
				conn.Close()
			}
		}(target)
	}
	wg.Wait()

	out, _ := runCmd("arp", "-a")
	re := regexp.MustCompile(`^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)`)

	var devices []Device
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		m := re.FindStringSubmatch(scanner.Text())
		if len(m) != 4 {
			continue
		}
		devIP := m[1]
		mac := strings.ToLower(strings.ReplaceAll(m[2], "-", ":"))
		if !strings.HasPrefix(devIP, prefix) || devIP == prefix+"255" || mac == "ff:ff:ff:ff:ff:ff" || strings.HasPrefix(mac, "01:00:5e:") {
			continue
		}
		if seen[devIP] {
			continue
		}
		seen[devIP] = true

		isRand := isLocallyAdministeredMAC(mac)
		vendor := lookupVendor(mac, isRand)
		devices = append(devices, Device{
			IP:       devIP,
			MAC:      mac,
			Vendor:   vendor,
			IsRandom: isRand,
		})
	}

	// Resolver hostname + sondeo ligero de servicios LAN para identificar qué es cada equipo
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
			devices[i].Services = probeLANServices(devices[i].IP)
		}(idx)
	}
	probeWg.Wait()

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

func lookupVendor(mac string, isRandom bool) string {
	if len(mac) >= 8 {
		if v, ok := ouiPrefixes[mac[:8]]; ok {
			return v
		}
	}
	if isRandom {
		return "MAC aleatoria (Móvil/PC)"
	}
	return "Desconocido"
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
		fmt.Printf("    %-14s | %-17s | %-24s | Servicios: %s %s\n",
			d.IP, d.MAC, truncate(name, 24), svc, status)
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
