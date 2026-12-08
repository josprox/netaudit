package main

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type DNSResult struct {
	Server    string  `json:"server"`
	Label     string  `json:"label"`
	LatencyMs float64 `json:"latency_ms"`
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
}

type PingStats struct {
	Target   string  `json:"target"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"loss_pct"`
	MinMs    float64 `json:"min_ms"`
	AvgMs    float64 `json:"avg_ms"`
	MaxMs    float64 `json:"max_ms"`
	JitterMs float64 `json:"jitter_ms"`
}

type NetworkAudit struct {
	LocalIP          string      `json:"local_ip"`
	GatewayIP        string      `json:"gateway_ip"`
	InterfaceName    string      `json:"interface_name"`
	ActiveVPNs       []string    `json:"active_vpns"`
	ConfiguredDNS    []DNSResult `json:"configured_dns"`
	PublicDNSBench   []DNSResult `json:"public_dns_bench"`
	BestPublicDNS    string      `json:"best_public_dns"`
	RouterPing       PingStats   `json:"router_ping"`
	InternetPing     PingStats   `json:"internet_ping"`
	DownloadMbps     float64     `json:"download_mbps"`
	UploadMbps       float64     `json:"upload_mbps"`
	LoadedPingAvgMs  float64     `json:"loaded_ping_avg_ms"`
	BufferbloatDelta float64     `json:"bufferbloat_delta_ms"`
}

func runNetworkAudit(runSpeed bool) NetworkAudit {
	localIP, gwIP, ifaceName, vpns := getNetworkTopology()
	dnsAddrs := getDNSServers(ifaceName)

	var configured []DNSResult
	for _, s := range dnsAddrs {
		configured = append(configured, testDNSServer(s, "Configurado"))
	}

	publicCandidates := []struct {
		ip    string
		label string
	}{
		{"8.8.8.8", "Google Primary"},
		{"8.8.4.4", "Google Secondary"},
		{"1.1.1.1", "Cloudflare"},
		{"9.9.9.9", "Quad9"},
	}
	var bench []DNSResult
	bestDNS := "8.8.8.8"
	bestMs := 1e9
	for _, c := range publicCandidates {
		res := testDNSServer(c.ip, c.label)
		bench = append(bench, res)
		if res.OK && res.LatencyMs < bestMs {
			bestMs = res.LatencyMs
			bestDNS = res.Server
		}
	}

	routerPing := measureTCPOrPing(gwIP, 8)
	inetPing := measureICMPPing("8.8.8.8", 8)

	var downMbps, upMbps, loadedAvg, delta float64
	if runSpeed {
		downMbps, loadedAvg = measureDownloadAndBufferbloat("8.8.8.8")
		if inetPing.AvgMs > 0 && loadedAvg > 0 {
			delta = loadedAvg - inetPing.AvgMs
		}
		upMbps = measureUpload()
	}

	return NetworkAudit{
		LocalIP:          localIP,
		GatewayIP:        gwIP,
		InterfaceName:    ifaceName,
		ActiveVPNs:       vpns,
		ConfiguredDNS:    configured,
		PublicDNSBench:   bench,
		BestPublicDNS:    bestDNS,
		RouterPing:       routerPing,
		InternetPing:     inetPing,
		DownloadMbps:     downMbps,
		UploadMbps:       upMbps,
		LoadedPingAvgMs:  loadedAvg,
		BufferbloatDelta: delta,
	}
}

func getNetworkTopology() (localIP, gatewayIP, ifaceName string, vpns []string) {
	gatewayIP = "192.168.1.1"
	ifaceName = "Wi-Fi"

	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		nameLower := strings.ToLower(iface.Name)
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			ip := ipnet.IP.To4()
			if strings.Contains(nameLower, "tailscale") || strings.Contains(nameLower, "wireguard") || strings.Contains(nameLower, "vpn") {
				vpns = append(vpns, fmt.Sprintf("%s (%s)", iface.Name, ip.String()))
			}
			if (strings.Contains(nameLower, "wi-fi") || strings.Contains(nameLower, "wlan")) && localIP == "" {
				localIP = ip.String()
				ifaceName = iface.Name
				gatewayIP = fmt.Sprintf("%d.%d.%d.1", ip[0], ip[1], ip[2])
			}
		}
	}
	return
}

func getDNSServers(ifaceName string) []string {
	out, _ := runCmd("netsh", "interface", "ipv4", "show", "dnsservers", ifaceName)
	re := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	matches := re.FindAllString(out, -1)
	seen := map[string]bool{}
	var res []string
	for _, m := range matches {
		if !seen[m] {
			seen[m] = true
			res = append(res, m)
		}
	}
	return res
}

func testDNSServer(server, label string) DNSResult {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2000 * time.Millisecond}
			return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2000*time.Millisecond)
		start := time.Now()
		_, err := r.LookupHost(ctx, "netflix.com")
		ms := float64(time.Since(start).Microseconds()) / 1000.0
		cancel()
		if err == nil {
			return DNSResult{Server: server, Label: label, LatencyMs: ms, OK: true}
		}
		lastErr = err
	}
	return DNSResult{Server: server, Label: label, LatencyMs: 2000, OK: false, Error: lastErr.Error()}
}

func measureTCPOrPing(target string, count int) PingStats {
	return measureICMPPing(target, count)
}

func measureICMPPing(target string, count int) PingStats {
	var rtts []float64
	re := regexp.MustCompile(`(?i)(?:tiempo|time)[=<]\s*(\d+)\s*ms`)
	for i := 0; i < count; i++ {
		out, err := runCmd("ping", "-n", "1", "-w", "1000", target)
		if err == nil {
			if m := re.FindStringSubmatch(out); len(m) == 2 {
				var ms float64
				fmt.Sscanf(m[1], "%f", &ms)
				rtts = append(rtts, ms)
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	stats := PingStats{
		Target:   target,
		Sent:     count,
		Received: len(rtts),
		LossPct:  float64(count-len(rtts)) / float64(count) * 100.0,
	}
	if len(rtts) == 0 {
		return stats
	}
	minV, maxV, sum := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	avg := sum / float64(len(rtts))
	var diffSum float64
	for i := 1; i < len(rtts); i++ {
		diffSum += math.Abs(rtts[i] - rtts[i-1])
	}
	jitter := 0.0
	if len(rtts) > 1 {
		jitter = diffSum / float64(len(rtts)-1)
	}
	stats.MinMs = minV
	stats.AvgMs = avg
	stats.MaxMs = maxV
	stats.JitterMs = jitter
	return stats
}

func measureDownloadAndBufferbloat(pingTarget string) (mbps float64, loadedPingAvg float64) {
	client := &http.Client{Timeout: 25 * time.Second}
	done := make(chan struct{})
	var pingRes PingStats
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		var rtts []float64
		re := regexp.MustCompile(`(?i)(?:tiempo|time)[=<]\s*(\d+)\s*ms`)
		for {
			select {
			case <-done:
				if len(rtts) > 0 {
					sum := 0.0
					for _, v := range rtts {
						sum += v
					}
					pingRes.AvgMs = sum / float64(len(rtts))
				}
				return
			default:
				out, err := runCmd("ping", "-n", "1", "-w", "1000", pingTarget)
				if err == nil {
					if m := re.FindStringSubmatch(out); len(m) == 2 {
						var ms float64
						fmt.Sscanf(m[1], "%f", &ms)
						rtts = append(rtts, ms)
					}
				}
			}
		}
	}()

	start := time.Now()
	resp, err := client.Get("https://speed.cloudflare.com/__down?bytes=20000000")
	if err == nil {
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		elapsed := time.Since(start).Seconds()
		if elapsed > 0 {
			mbps = (float64(n) * 8.0) / elapsed / 1_000_000.0
		}
	}
	close(done)
	wg.Wait()
	return mbps, pingRes.AvgMs
}

func measureUpload() float64 {
	payload := make([]byte, 5*1024*1024) // 5 MiB
	client := &http.Client{Timeout: 25 * time.Second}
	start := time.Now()
	resp, err := client.Post("https://speed.cloudflare.com/__up", "application/octet-stream", io.NopCloser(strings.NewReader(string(payload))))
	if err != nil {
		return 0
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		return 0
	}
	return (float64(len(payload)) * 8.0) / elapsed / 1_000_000.0
}

func printNetworkAudit(n NetworkAudit, runSpeed bool) {
	fmt.Println("[3] TOPOLOGÍA, VPN Y DNS")
	fmt.Printf("    IP local / Gateway : %s -> %s (%s)\n", n.LocalIP, n.GatewayIP, n.InterfaceName)
	if len(n.ActiveVPNs) > 0 {
		fmt.Printf("    VPNs activas       : %s\n", strings.Join(n.ActiveVPNs, ", "))
	}
	fmt.Println("    DNS configurados:")
	for _, d := range n.ConfiguredDNS {
		if d.OK {
			fmt.Printf("      [OK]  %-15s -> %.1f ms\n", d.Server, d.LatencyMs)
		} else {
			fmt.Printf("      [!]   %-15s -> FALLÓ (%s)\n", d.Server, d.Error)
		}
	}
	fmt.Println("    Benchmark DNS públicos:")
	for _, d := range n.PublicDNSBench {
		if d.OK {
			fmt.Printf("      - %-15s (%-16s): %.1f ms\n", d.Server, d.Label, d.LatencyMs)
		} else {
			fmt.Printf("      - %-15s (%-16s): TIMEOUT / PÉRDIDA\n", d.Server, d.Label)
		}
	}
	fmt.Printf("    -> DNS más rápido desde tu red: %s\n\n", n.BestPublicDNS)

	fmt.Println("[4] LATENCIA, JITTER Y ESTABILIDAD")
	fmt.Printf("    Router (%s)   : %.0f%% pérdida | min %.0f / med %.1f / max %.0f ms | jitter %.1f ms\n",
		n.RouterPing.Target, n.RouterPing.LossPct, n.RouterPing.MinMs, n.RouterPing.AvgMs, n.RouterPing.MaxMs, n.RouterPing.JitterMs)
	fmt.Printf("    Internet (8.8.8.8)   : %.0f%% pérdida | min %.0f / med %.1f / max %.0f ms | jitter %.1f ms\n\n",
		n.InternetPing.LossPct, n.InternetPing.MinMs, n.InternetPing.AvgMs, n.InternetPing.MaxMs, n.InternetPing.JitterMs)

	if runSpeed {
		fmt.Println("[5] VELOCIDAD Y BUFFERBLOAT (CARGA REAL)")
		fmt.Printf("    Descarga (20 MB)     : %.2f Mbps\n", n.DownloadMbps)
		fmt.Printf("    Subida   (5 MiB)     : %.2f Mbps\n", n.UploadMbps)
		if n.LoadedPingAvgMs > 0 {
			fmt.Printf("    Latencia bajo carga  : %.1f ms (aumento de +%.1f ms)\n", n.LoadedPingAvgMs, n.BufferbloatDelta)
		}
		fmt.Println()
	}
}

func applyWindowsDNS(ifaceName string, mode string, servers []string) error {
	if ifaceName == "" {
		ifaceName = "Wi-Fi"
	}
	var cmds []string
	if mode == "auto" || len(servers) == 0 {
		cmds = append(cmds, fmt.Sprintf(`netsh interface ipv4 set dnsservers name="%s" source=dhcp`, ifaceName))
	} else {
		for _, s := range servers {
			ip := net.ParseIP(strings.TrimSpace(s))
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("IP DNS inválida: %s", s)
			}
		}
		primary := strings.TrimSpace(servers[0])
		cmds = append(cmds, fmt.Sprintf(`netsh interface ipv4 set dnsservers name="%s" static %s primary`, ifaceName, primary))
		if len(servers) > 1 {
			secondary := strings.TrimSpace(servers[1])
			cmds = append(cmds, fmt.Sprintf(`netsh interface ipv4 add dnsservers name="%s" %s index=2`, ifaceName, secondary))
		}
	}
	cmds = append(cmds, "ipconfig /flushdns")
	joined := strings.Join(cmds, " && ")

	// Intentar directo (si ya tiene permisos de administrador)
	if _, err := runCmd("cmd", "/c", joined); err == nil {
		return nil
	}
	// Si requiere elevación UAC, solicitarla con Start-Process -Verb RunAs
	psArg := strings.ReplaceAll(joined, "'", "''")
	psCmd := fmt.Sprintf("Start-Process cmd -ArgumentList '/c %s' -Verb RunAs -Wait -WindowStyle Hidden", psArg)
	out, err := runCmd("powershell", "-NoProfile", "-Command", psCmd)
	if err != nil {
		return fmt.Errorf("no se pudo aplicar DNS (¿se canceló UAC?): %v %s", err, strings.TrimSpace(out))
	}
	return nil
}
