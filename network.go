package main

import (
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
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

func runNetworkBaseAudit() NetworkAudit {
	localIP, gwIP, ifaceName, vpns := getNetworkTopology()
	dnsAddrs := getSystemDNSServers(ifaceName)

	var (
		configured []DNSResult
		bench      []DNSResult
		bestDNS    = "8.8.8.8"
		routerPing PingStats
		inetPing   PingStats
		wg         sync.WaitGroup
	)

	// DNS configurados en paralelo
	configured = make([]DNSResult, len(dnsAddrs))
	for i, s := range dnsAddrs {
		wg.Add(1)
		go func(idx int, srv string) {
			defer wg.Done()
			configured[idx] = testDNSServer(srv, "Configurado")
		}(i, s)
	}

	// Benchmark DNS públicos en paralelo
	publicCandidates := []struct {
		ip    string
		label string
	}{
		{"8.8.8.8", "Google Primary"},
		{"8.8.4.4", "Google Secondary"},
		{"1.1.1.1", "Cloudflare"},
		{"9.9.9.9", "Quad9"},
	}
	bench = make([]DNSResult, len(publicCandidates))
	for i, c := range publicCandidates {
		wg.Add(1)
		go func(idx int, ip, label string) {
			defer wg.Done()
			bench[idx] = testDNSServer(ip, label)
		}(i, c.ip, c.label)
	}

	// Ping router e internet en paralelo
	wg.Add(2)
	go func() {
		defer wg.Done()
		if gwIP != "" {
			routerPing = measureICMPPing(gwIP, 8)
		}
	}()
	go func() {
		defer wg.Done()
		inetPing = measureICMPPing("8.8.8.8", 8)
	}()

	wg.Wait()

	bestMs := 1e9
	for _, res := range bench {
		if res.OK && res.LatencyMs < bestMs {
			bestMs = res.LatencyMs
			bestDNS = res.Server
		}
	}

	return NetworkAudit{
		LocalIP:        localIP,
		GatewayIP:      gwIP,
		InterfaceName:  ifaceName,
		ActiveVPNs:     vpns,
		ConfiguredDNS:  configured,
		PublicDNSBench: bench,
		BestPublicDNS:  bestDNS,
		RouterPing:     routerPing,
		InternetPing:   inetPing,
	}
}

func runSpeedAudit(baseInetAvgMs float64) (downMbps, upMbps, loadedAvg, delta float64) {
	downMbps, loadedAvg = measureDownloadAndBufferbloat("8.8.8.8")
	if baseInetAvgMs > 0 && loadedAvg > 0 {
		delta = loadedAvg - baseInetAvgMs
	}
	upMbps = measureUpload()
	return
}

func runNetworkAudit(runSpeed bool) NetworkAudit {
	n := runNetworkBaseAudit()
	if runSpeed {
		n.DownloadMbps, n.UploadMbps, n.LoadedPingAvgMs, n.BufferbloatDelta = runSpeedAudit(n.InternetPing.AvgMs)
	}
	return n
}

func getNetworkTopology() (localIP, gatewayIP, ifaceName string, vpns []string) {
	ifaceName = ""
	realGW := getDefaultGateway()

	ifaces, err := net.Interfaces()
	if err != nil {
		gatewayIP = realGW
		return
	}
	var fallbackIP, fallbackName string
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
			if strings.Contains(nameLower, "tailscale") || strings.Contains(nameLower, "wireguard") || strings.Contains(nameLower, "vpn") || strings.HasPrefix(nameLower, "tun") || strings.HasPrefix(nameLower, "utun") {
				vpns = append(vpns, fmt.Sprintf("%s (%s)", iface.Name, ip.String()))
				continue
			}
			if strings.Contains(nameLower, "vmware") || strings.Contains(nameLower, "virtual") || strings.Contains(nameLower, "docker") || strings.Contains(nameLower, "veth") || strings.Contains(nameLower, "vethernet") {
				continue
			}
			isWifi := strings.Contains(nameLower, "wi-fi") || strings.Contains(nameLower, "wlan") || strings.HasPrefix(nameLower, "wlp") || nameLower == "en0"
			if isWifi && localIP == "" {
				localIP = ip.String()
				ifaceName = iface.Name
			} else if fallbackIP == "" {
				fallbackIP = ip.String()
				fallbackName = iface.Name
			}
		}
	}
	if localIP == "" && fallbackIP != "" {
		localIP = fallbackIP
		ifaceName = fallbackName
	}
	if realGW != "" {
		gatewayIP = realGW
	} else if localIP != "" {
		if ip := net.ParseIP(localIP).To4(); ip != nil {
			gatewayIP = fmt.Sprintf("%d.%d.%d.1", ip[0], ip[1], ip[2])
		}
	}
	return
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

func measureICMPPing(target string, count int) PingStats {
	var rtts []float64
	for i := 0; i < count; i++ {
		if ms, ok := pingOnce(target, 1000); ok {
			rtts = append(rtts, ms)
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
	var pingAvg float64
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		var rtts []float64
		for {
			select {
			case <-done:
				if len(rtts) > 0 {
					sum := 0.0
					for _, v := range rtts {
						sum += v
					}
					pingAvg = sum / float64(len(rtts))
				}
				return
			default:
				if ms, ok := pingOnce(pingTarget, 1000); ok {
					rtts = append(rtts, ms)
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
	return mbps, pingAvg
}

func measureUpload() float64 {
	payload := make([]byte, 5*1024*1024)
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
