package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type Recommendation struct {
	Severity string `json:"severity"` // CRITICO, MEJORA, OK
	Message  string `json:"message"`
}

type StreamingProfile struct {
	MaxQuality string `json:"max_quality"`
	Status     string `json:"status"` // Optimo, Aceptable, Limitado
	Summary    string `json:"summary"`
}

type GamingProfile struct {
	Rating  string `json:"rating"` // Competitivo, Bueno, Regular, Inestable
	Summary string `json:"summary"`
}

type FullReport struct {
	Timestamp       string           `json:"timestamp"`
	HealthScore     int              `json:"health_score"`
	Streaming       StreamingProfile `json:"streaming"`
	Gaming          GamingProfile    `json:"gaming"`
	Wifi            WifiAudit        `json:"wifi"`
	Network         NetworkAudit     `json:"network"`
	Devices         DevicesAudit     `json:"devices"`
	Recommendations []Recommendation `json:"recommendations"`
}

func evaluateStreaming(w WifiAudit, n NetworkAudit, runSpeed bool) StreamingProfile {
	if !runSpeed {
		if n.InternetPing.LossPct > 2 || n.RouterPing.LossPct > 2 {
			return StreamingProfile{
				MaxQuality: "Variable (pérdida de paquetes)",
				Status:     "Limitado",
				Summary:    "Hay pérdida de paquetes; ejecuta con test de velocidad para medir el ancho de banda real.",
			}
		}
		if strings.Contains(w.Interface.Band, "5") && w.Interface.SignalPct >= 65 {
			return StreamingProfile{
				MaxQuality: "Apto para 4K UHD (según enlace Wi-Fi)",
				Status:     "Optimo",
				Summary:    "Enlace 5 GHz estable. Ejecuta sin '-speed=false' para medir los Mbps reales.",
			}
		}
		return StreamingProfile{
			MaxQuality: "Full HD 1080p estimado",
			Status:     "Aceptable",
			Summary:    "Prueba con velocidad activada para confirmar capacidad 4K.",
		}
	}

	dl := n.DownloadMbps
	loss := n.InternetPing.LossPct + n.RouterPing.LossPct
	if loss > 3 {
		return StreamingProfile{
			MaxQuality: "1080p / con posibles pausas",
			Status:     "Limitado",
			Summary:    fmt.Sprintf("Aunque tienes %.1f Mbps, hay pérdida de paquetes (%.0f%%) que puede causar buffering.", dl, loss),
		}
	}
	if dl >= 100 {
		return StreamingProfile{
			MaxQuality: "4K UHD / HDR Multi-Stream (3-4 TVs)",
			Status:     "Optimo",
			Summary:    fmt.Sprintf("%.1f Mbps reales permiten múltiples streams 4K simultáneos sin cortes.", dl),
		}
	}
	if dl >= 25 {
		return StreamingProfile{
			MaxQuality: "4K UHD / HDR (1-2 pantallas)",
			Status:     "Optimo",
			Summary:    fmt.Sprintf("%.1f Mbps reales son suficientes para Netflix, YouTube o Prime Video en 4K.", dl),
		}
	}
	if dl >= 10 {
		return StreamingProfile{
			MaxQuality: "Full HD 1080p fluido",
			Status:     "Aceptable",
			Summary:    fmt.Sprintf("%.1f Mbps van bien para 1080p, pero justos para 4K.", dl),
		}
	}
	if dl >= 5 {
		return StreamingProfile{
			MaxQuality: "HD 720p",
			Status:     "Limitado",
			Summary:    fmt.Sprintf("%.1f Mbps alcanzan para 720p en una sola pantalla.", dl),
		}
	}
	return StreamingProfile{
		MaxQuality: "SD 480p o inferior",
		Status:     "Limitado",
		Summary:    fmt.Sprintf("Solo %.1f Mbps disponibles; habrá buffering frecuente.", dl),
	}
}

func evaluateGaming(n NetworkAudit, runSpeed bool) GamingProfile {
	ping := n.InternetPing.AvgMs
	jitter := n.InternetPing.JitterMs + n.RouterPing.JitterMs
	loss := n.InternetPing.LossPct + n.RouterPing.LossPct
	bloat := n.BufferbloatDelta

	if loss > 2 {
		return GamingProfile{
			Rating:  "Inestable",
			Summary: fmt.Sprintf("Pérdida de paquetes del %.0f%%; notarás tirones (rubberbanding) o desconexiones.", loss),
		}
	}
	if runSpeed && bloat > 60 {
		return GamingProfile{
			Rating:  "Regular",
			Summary: fmt.Sprintf("Ping base de %.1f ms, pero sube +%.0f ms bajo carga (bufferbloat). Si alguien descarga, tendrás lag.", ping, bloat),
		}
	}
	if ping <= 35 && jitter <= 6 && (!runSpeed || bloat <= 25) {
		return GamingProfile{
			Rating:  "Competitivo",
			Summary: fmt.Sprintf("Ping %.1f ms, jitter total %.1f ms y 0%% pérdida. Excelente para FPS/MOBA competitivos.", ping, jitter),
		}
	}
	if ping <= 65 && jitter <= 15 {
		return GamingProfile{
			Rating:  "Bueno",
			Summary: fmt.Sprintf("Ping %.1f ms y jitter %.1f ms. Muy jugable para títulos online.", ping, jitter),
		}
	}
	return GamingProfile{
		Rating:  "Regular",
		Summary: fmt.Sprintf("Ping %.1f ms / jitter %.1f ms. Conviene usar cable Ethernet o acercarse al router.", ping, jitter),
	}
}

func evaluateHealth(w WifiAudit, n NetworkAudit, d DevicesAudit, runSpeed bool) (int, []Recommendation) {
	score := 100
	var recs []Recommendation

	if w.Interface.SignalPct > 0 && w.Interface.SignalPct < 55 {
		score -= 15
		recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("Señal Wi-Fi baja (%d%%). Acerca el router o usa cable Ethernet.", w.Interface.SignalPct)})
	}
	if strings.Contains(w.Interface.Band, "2.4") {
		score -= 10
		recs = append(recs, Recommendation{"MEJORA", "Estás conectado a 2.4 GHz. Cambia a la red 5 GHz para mejor streaming y menor latencia."})
	}
	if w.Interface.Channel > 0 && w.Interface.Channel <= 14 && w.Interface.Channel != w.BestChannel24 {
		score -= 5
		recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("Canal 2.4 GHz actual (%d) tiene congestión; cambia al canal %d.", w.Interface.Channel, w.BestChannel24)})
	} else if w.Interface.Channel >= 32 && w.Interface.Channel != w.BestChannel5 {
		recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("En 5 GHz, el canal %d tiene menos interferencia vecina que el %d.", w.BestChannel5, w.Interface.Channel)})
	}
	if strings.Contains(strings.ToUpper(w.Interface.Auth), "WEP") || strings.Contains(strings.ToUpper(w.Interface.Auth), "OPEN") {
		score -= 25
		recs = append(recs, Recommendation{"CRITICO", "Seguridad Wi-Fi débil (" + w.Interface.Auth + "). Usa WPA2-AES o WPA3."})
	}

	hasDeadDNS := false
	for _, dns := range n.ConfiguredDNS {
		if !dns.OK {
			hasDeadDNS = true
			score -= 25
			if dns.Server == n.BestPublicDNS {
				recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("El DNS configurado %s no respondió a tiempo.", dns.Server)})
			} else {
				recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("El DNS configurado %s no responde. Cámbialo en el router a %s.", dns.Server, n.BestPublicDNS)})
			}
		} else if dns.LatencyMs > 200 {
			score -= 8
			recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("DNS %s lento (%.0f ms). %s respondió más rápido.", dns.Server, dns.LatencyMs, n.BestPublicDNS)})
		}
	}
	if !hasDeadDNS && len(n.ConfiguredDNS) > 0 && n.BestPublicDNS != "" && n.ConfiguredDNS[0].Server != n.BestPublicDNS {
		recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("El DNS más rápido desde tu ISP ahora mismo es %s (considera ponerlo como primario).", n.BestPublicDNS)})
	}

	if n.RouterPing.LossPct > 0 {
		score -= 15
		recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("Pérdida de paquetes hacia el router (%.0f%%). Revisa interferencias Wi-Fi.", n.RouterPing.LossPct)})
	}
	if n.InternetPing.LossPct > 5 {
		score -= 15
		recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("Pérdida de paquetes hacia internet (%.0f%%). Posible saturación o problema del ISP.", n.InternetPing.LossPct)})
	}
	if n.RouterPing.JitterMs > 15 {
		score -= 8
		recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("Jitter Wi-Fi elevado (%.1f ms). Revisa canales o interferencias.", n.RouterPing.JitterMs)})
	}

	if runSpeed {
		if n.DownloadMbps > 0 && n.DownloadMbps < 25 {
			score -= 20
			recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("Velocidad de bajada baja para 4K (%.1f Mbps). Mínimo recomendado: 25 Mbps.", n.DownloadMbps)})
		}
		if n.BufferbloatDelta > 80 {
			score -= 10
			recs = append(recs, Recommendation{"MEJORA", fmt.Sprintf("Bufferbloat detectado (+%.0f ms bajo carga). Activa QoS/WMM en el router.", n.BufferbloatDelta)})
		}
	}

	if d.NewCount > 0 {
		score -= 15
		recs = append(recs, Recommendation{"CRITICO", fmt.Sprintf("Se detectaron %d dispositivo(s) nuevo(s). Verifica que sean tuyos o cambia la clave Wi-Fi.", d.NewCount)})
	}

	if score < 0 {
		score = 0
	}
	if len(recs) == 0 {
		recs = append(recs, Recommendation{"OK", "Tu red está en excelente estado para streaming 4K y juegos online."})
	}
	return score, recs
}

func printSummaryAndRecommendations(r FullReport) {
	fmt.Println("[7] EXPERIENCIA ESTIMADA: STREAMING Y GAMING")
	fmt.Printf("    Streaming : [%s] %s — %s\n", r.Streaming.Status, r.Streaming.MaxQuality, r.Streaming.Summary)
	fmt.Printf("    Gaming    : [%s] %s\n\n", r.Gaming.Rating, r.Gaming.Summary)

	fmt.Println("[8] DIAGNÓSTICO FINAL Y PLAN DE ACCIÓN")
	fmt.Printf("    PUNTUACIÓN DE SALUD DE RED: %d / 100\n", r.HealthScore)
	for _, rec := range r.Recommendations {
		fmt.Printf("    [%-7s] %s\n", rec.Severity, rec.Message)
	}
}

func exportJSON(path string, report FullReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func exportHTML(path string, r FullReport) error {
	var rows strings.Builder
	for _, d := range r.Devices.Devices {
		status := "Conocido / Sin lista"
		if d.IsNew {
			status = "<b style='color:#dc2626'>NUEVO / REVISAR</b>"
		} else if d.Label != "" {
			status = d.Label
		}
		name := d.Hostname
		if name == "" {
			name = d.Vendor
		}
		rows.WriteString(fmt.Sprintf("<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
			d.IP, d.MAC, name, strings.Join(d.Services, ", "), status))
	}

	var recHTML strings.Builder
	for _, rec := range r.Recommendations {
		color := "#0284c7"
		if rec.Severity == "CRITICO" {
			color = "#dc2626"
		} else if rec.Severity == "OK" {
			color = "#16a34a"
		}
		recHTML.WriteString(fmt.Sprintf("<li><strong style='color:%s'>[%s]</strong> %s</li>\n", color, rec.Severity, rec.Message))
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>Auditoría de Red</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0}
h1,h2{color:#38bdf8}.card{background:#1e293b;padding:1.2rem;border-radius:10px;margin-bottom:1rem}
table{width:100%%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #334155}
code{background:#0f172a;padding:2px 6px;border-radius:4px}
</style></head><body>
<h1>Auditoría Completa de Red — %s</h1>
<div class="card"><h2>Salud General: %d / 100</h2>
<p><b>Streaming:</b> [%s] %s — %s</p>
<p><b>Gaming:</b> [%s] %s</p>
<ul>%s</ul></div>
<div class="card"><h2>Wi-Fi y Canales</h2>
<p><b>Red:</b> %s (%s) | <b>Canal:</b> %d (%s) | <b>Enlace:</b> %d/%d Mbps | <b>Señal:</b> %d%% (%d dBm)</p>
<p><b>Mejor canal 2.4 GHz:</b> %d | <b>Mejor canal 5 GHz:</b> %d</p></div>
<div class="card"><h2>Velocidad, Latencia y DNS</h2>
<p><b>Descarga:</b> %.2f Mbps | <b>Subida:</b> %.2f Mbps | <b>Ping Router:</b> %.1f ms | <b>Ping Internet:</b> %.1f ms | <b>Bufferbloat:</b> +%.1f ms</p>
<p><b>DNS más rápido recomendado:</b> %s</p></div>
<div class="card"><h2>Dispositivos Detectados (%d)</h2>
<table><tr><th>IP</th><th>MAC</th><th>Equipo / Fabricante</th><th>Servicios LAN</th><th>Estado</th></tr>%s</table></div>
</body></html>`,
		r.Timestamp, r.HealthScore,
		r.Streaming.Status, r.Streaming.MaxQuality, r.Streaming.Summary,
		r.Gaming.Rating, r.Gaming.Summary,
		recHTML.String(),
		r.Wifi.Interface.SSID, r.Wifi.Interface.BSSID, r.Wifi.Interface.Channel, r.Wifi.Interface.Band,
		r.Wifi.Interface.RxMbps, r.Wifi.Interface.TxMbps, r.Wifi.Interface.SignalPct, r.Wifi.Interface.RSSI,
		r.Wifi.BestChannel24, r.Wifi.BestChannel5,
		r.Network.DownloadMbps, r.Network.UploadMbps, r.Network.RouterPing.AvgMs, r.Network.InternetPing.AvgMs, r.Network.BufferbloatDelta,
		r.Network.BestPublicDNS,
		len(r.Devices.Devices), rows.String())

	return os.WriteFile(path, []byte(html), 0644)
}
