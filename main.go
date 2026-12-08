package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func main() {
	cliMode := flag.Bool("cli", false, "Ejecutar en modo consola/CLI sin abrir ventana gráfica (ideal para IAs y scripts)")
	jsonStdout := flag.Bool("json", false, "Imprimir el reporte completo en JSON por stdout (activa modo CLI)")
	saveKnown := flag.Bool("save", false, "Guardar los dispositivos detectados actualmente como conocidos en known_devices.json")
	runSpeed := flag.Bool("speed", true, "Ejecutar prueba de velocidad (bajada/subida) y bufferbloat")
	knownFile := flag.String("known", "known_devices.json", "Archivo JSON de dispositivos conocidos")
	jsonOut := flag.String("json-file", "", "Guardar reporte completo en archivo JSON (ej. -json-file audit.json)")
	htmlOut := flag.String("html", "", "Guardar reporte visual en HTML (ej. -html report.html)")
	setDNS := flag.String("set-dns", "", "Cambiar DNS de Wi-Fi en Windows (ej. '8.8.8.8,1.1.1.1' o 'auto')")
	lookupMAC := flag.String("mac", "", "Consultar fabricante de una dirección MAC vía API OUI (ej. -mac 94:b3:f7:34:31:92)")
	port := flag.Int("port", 0, "Puerto local para la GUI (0 = automático)")
	flag.Parse()

	if *lookupMAC != "" {
		norm := normalizeMAC(*lookupMAC)
		isRand := isLocallyAdministeredMAC(norm)
		vendor := lookupVendor(norm, isRand)
		saveOUICache()
		if *jsonStdout {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"mac":       norm,
				"vendor":    vendor,
				"is_random": isRand,
			})
		} else {
			fmt.Printf("MAC: %s | Fabricante: %s | MAC aleatoria: %v\n", norm, vendor, isRand)
		}
		return
	}

	knownPath := resolvePath(*knownFile)

	if *setDNS != "" {
		_, _, ifaceName, _ := getNetworkTopology()
		var err error
		if strings.EqualFold(strings.TrimSpace(*setDNS), "auto") {
			err = applySystemDNS(ifaceName, "auto", nil)
		} else {
			parts := strings.Split(*setDNS, ",")
			err = applySystemDNS(ifaceName, "static", parts)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error aplicando DNS: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[OK] DNS actualizados en '%s' (%s).\n", ifaceName, *setDNS)
		if !*cliMode && !*jsonStdout {
			return
		}
	}

	// Si no se especificaron flags de consola/exportación, abrir GUI visual por defecto
	useCLI := *cliMode || *jsonStdout || *saveKnown || *jsonOut != "" || *htmlOut != ""
	if !useCLI {
		startGUI(*port, knownPath)
		return
	}

	report := executeFullAudit(*runSpeed, knownPath, *saveKnown)

	if *jsonStdout {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Println("====================================================================")
		fmt.Println("  NETAUDIT — AUDITORÍA COMPLETA DE WI-FI, CANALES, RED E INTRUSOS")
		fmt.Println("====================================================================")
		fmt.Printf("Fecha: %s\n\n", report.Timestamp)
		printWifiAudit(report.Wifi)
		printNetworkAudit(report.Network, *runSpeed)
		printDevicesAudit(report.Devices)
		printSummaryAndRecommendations(report)
		fmt.Println("\n====================================================================")
		fmt.Println("  Flags: -cli | -json | -save | -speed=false | -html report.html")
		fmt.Println("====================================================================")
	}

	if *jsonOut != "" {
		if err := exportJSON(*jsonOut, report); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error exportando JSON: %v\n", err)
		}
	}
	if *htmlOut != "" {
		if err := exportHTML(*htmlOut, report); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Error exportando HTML: %v\n", err)
		}
	}
}

func executeFullAudit(runSpeed bool, knownPath string, saveKnown bool) FullReport {
	return executeStreamingAudit(runSpeed, knownPath, saveKnown, nil)
}

func executeStreamingAudit(runSpeed bool, knownPath string, saveKnown bool, emit func(event string, payload any)) FullReport {
	now := time.Now().Format("2006-01-02 15:04:05")
	localIP, _, _, _ := getNetworkTopology()

	var (
		wifiAudit WifiAudit
		netAudit  NetworkAudit
		devAudit  DevicesAudit
		wg        sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		wifiAudit = runWifiAudit()
		if emit != nil {
			emit("wifi", wifiAudit)
		}
	}()

	go func() {
		defer wg.Done()
		netAudit = runNetworkBaseAudit()
		if emit != nil {
			emit("network", netAudit)
		}
		if runSpeed {
			netAudit.DownloadMbps, netAudit.UploadMbps, netAudit.LoadedPingAvgMs, netAudit.BufferbloatDelta = runSpeedAudit(netAudit.InternetPing.AvgMs)
			if emit != nil {
				emit("speed", map[string]float64{
					"download_mbps":      netAudit.DownloadMbps,
					"upload_mbps":        netAudit.UploadMbps,
					"loaded_ping_avg_ms": netAudit.LoadedPingAvgMs,
					"bufferbloat_delta":  netAudit.BufferbloatDelta,
				})
			}
		}
	}()

	go func() {
		defer wg.Done()
		devAudit = runDevicesAudit(localIP, knownPath, saveKnown)
		if emit != nil {
			emit("devices", devAudit)
		}
	}()

	wg.Wait()

	score, recs := evaluateHealth(wifiAudit, netAudit, devAudit, runSpeed)
	stream := evaluateStreaming(wifiAudit, netAudit, runSpeed)
	game := evaluateGaming(netAudit, runSpeed)

	rep := FullReport{
		Timestamp:       now,
		HealthScore:     score,
		Streaming:       stream,
		Gaming:          game,
		Wifi:            wifiAudit,
		Network:         netAudit,
		Devices:         devAudit,
		Recommendations: recs,
	}
	if emit != nil {
		emit("done", rep)
	}
	return rep
}

func resolvePath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if !strings.Contains(strings.ToLower(dir), "go-build") {
			return filepath.Join(dir, p)
		}
	}
	wd, _ := os.Getwd()
	return filepath.Join(wd, p)
}

func runCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideChildWindow(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
