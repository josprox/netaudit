package main

import (
	"bufio"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type WifiInterface struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Band      string `json:"band"`
	Channel   int    `json:"channel"`
	RadioType string `json:"radio_type"`
	Auth      string `json:"auth"`
	Cipher    string `json:"cipher"`
	RxMbps    int    `json:"rx_mbps"`
	TxMbps    int    `json:"tx_mbps"`
	SignalPct int    `json:"signal_pct"`
	RSSI      int    `json:"rssi_dbm"`
}

type NeighborAP struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Channel   int    `json:"channel"`
	SignalPct int    `json:"signal_pct"`
	RadioType string `json:"radio_type"`
	Band      string `json:"band"`
	IsOwn     bool   `json:"is_own"`
}

type ChannelScore struct {
	Channel int     `json:"channel"`
	APCount int     `json:"ap_count"`
	Score   float64 `json:"congestion_score"`
}

type WifiAudit struct {
	Interface     WifiInterface  `json:"interface"`
	Neighbors     []NeighborAP   `json:"neighbors"`
	Scores24      []ChannelScore `json:"scores_24ghz"`
	Scores5       []ChannelScore `json:"scores_5ghz"`
	BestChannel24 int            `json:"best_channel_24ghz"`
	BestChannel5  int            `json:"best_channel_5ghz"`
}

func runWifiAudit() WifiAudit {
	iface, _ := getWifiInterface()
	aps, _ := scanWifiNetworks(iface)

	cand24 := []int{1, 6, 11}
	var scores24 []ChannelScore
	best24, minScore24 := 1, 1e9
	if iface.Channel >= 1 && iface.Channel <= 14 {
		best24 = iface.Channel
	}
	for _, c := range cand24 {
		score := 0.0
		count := 0
		for _, ap := range aps {
			if ap.IsOwn || ap.Channel < 1 || ap.Channel > 14 {
				continue
			}
			dist := abs(ap.Channel - c)
			if dist == 0 {
				count++
			}
			if dist < 5 {
				weight := float64(5-dist) / 5.0
				score += float64(ap.SignalPct) * weight
			}
		}
		scores24 = append(scores24, ChannelScore{Channel: c, APCount: count, Score: score})
		if score < minScore24 || (score == minScore24 && c == iface.Channel) {
			minScore24 = score
			best24 = c
		}
	}

	cand5 := []int{36, 40, 44, 48, 149, 153, 157, 161}
	var scores5 []ChannelScore
	best5, minScore5 := 48, 1e9
	if iface.Channel >= 32 {
		best5 = iface.Channel
	}
	for _, c := range cand5 {
		score := 0.0
		count := 0
		for _, ap := range aps {
			if ap.IsOwn || ap.Channel < 32 {
				continue
			}
			dist := abs(ap.Channel - c)
			if dist == 0 {
				count++
				score += float64(ap.SignalPct) * 1.5
			} else if dist <= 8 {
				score += float64(ap.SignalPct) * 0.5
			}
		}
		scores5 = append(scores5, ChannelScore{Channel: c, APCount: count, Score: score})
		if score < minScore5 || (score == minScore5 && c == iface.Channel) {
			minScore5 = score
			best5 = c
		}
	}

	return WifiAudit{
		Interface:     iface,
		Neighbors:     aps,
		Scores24:      scores24,
		Scores5:       scores5,
		BestChannel24: best24,
		BestChannel5:  best5,
	}
}

func getWifiInterface() (WifiInterface, error) {
	out, err := runCmd("netsh", "wlan", "show", "interfaces")
	if err != nil && out == "" {
		return WifiInterface{}, err
	}
	var w WifiInterface
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch {
		case key == "ssid":
			w.SSID = val
		case strings.Contains(key, "bssid"):
			w.BSSID = strings.ToLower(val)
		case key == "banda" || key == "band":
			w.Band = val
		case key == "canal" || key == "channel":
			w.Channel, _ = strconv.Atoi(val)
		case strings.Contains(key, "tipo de radio") || strings.Contains(key, "radio type"):
			w.RadioType = val
		case strings.Contains(key, "autenticación") || strings.Contains(key, "authentication"):
			w.Auth = val
		case key == "cifrado" || key == "cipher":
			w.Cipher = val
		case strings.Contains(key, "recepción") || strings.Contains(key, "receive rate"):
			w.RxMbps, _ = strconv.Atoi(val)
		case strings.Contains(key, "transmisión") || strings.Contains(key, "transmit rate"):
			w.TxMbps, _ = strconv.Atoi(val)
		case key == "señal" || key == "signal":
			w.SignalPct, _ = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(val, "%")))
		case key == "rssi":
			w.RSSI, _ = strconv.Atoi(val)
		}
	}
	return w, nil
}

func scanWifiNetworks(own WifiInterface) ([]NeighborAP, error) {
	out, err := runCmd("netsh", "wlan", "show", "networks", "mode=bssid")
	if err != nil && out == "" {
		return nil, err
	}
	var aps []NeighborAP
	var currentSSID string
	var currentAP *NeighborAP

	ownPrefix := ""
	if len(own.BSSID) >= 14 {
		ownPrefix = own.BSSID[:14]
	}

	flush := func() {
		if currentAP != nil && currentAP.BSSID != "" {
			if currentAP.Channel > 0 {
				if currentAP.Channel <= 14 {
					currentAP.Band = "2.4 GHz"
				} else {
					currentAP.Band = "5 GHz"
				}
			}
			// Identificar si es nuestra propia red (mismo BSSID o mismo router dual-band)
			if currentAP.BSSID == own.BSSID || (ownPrefix != "" && strings.HasPrefix(currentAP.BSSID, ownPrefix)) {
				currentAP.IsOwn = true
			}
			aps = append(aps, *currentAP)
		}
		currentAP = nil
	}

	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])

		switch {
		case strings.HasPrefix(key, "ssid "):
			flush()
			currentSSID = val
			if currentSSID == "" {
				currentSSID = "(oculta)"
			}
		case strings.HasPrefix(key, "bssid "):
			flush()
			currentAP = &NeighborAP{
				SSID:  currentSSID,
				BSSID: strings.ToLower(val),
			}
		case currentAP != nil && (key == "señal" || key == "signal"):
			currentAP.SignalPct, _ = strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(val, "%")))
		case currentAP != nil && (key == "canal" || key == "channel"):
			currentAP.Channel, _ = strconv.Atoi(val)
		case currentAP != nil && (strings.Contains(key, "tipo de radio") || strings.Contains(key, "radio type")):
			currentAP.RadioType = val
		}
	}
	flush()

	sort.Slice(aps, func(i, j int) bool {
		return aps[i].SignalPct > aps[j].SignalPct
	})
	return aps, nil
}

func printWifiAudit(a WifiAudit) {
	w := a.Interface
	fmt.Println("[1] INTERFAZ WI-FI ACTUAL")
	fmt.Printf("    SSID / BSSID : %s (%s)\n", w.SSID, w.BSSID)
	fmt.Printf("    Banda/Canal  : %s | Canal %d | Radio: %s\n", w.Band, w.Channel, w.RadioType)
	fmt.Printf("    Seguridad    : %s (%s)\n", w.Auth, w.Cipher)
	fmt.Printf("    Enlace       : Rx %d Mbps / Tx %d Mbps\n", w.RxMbps, w.TxMbps)
	fmt.Printf("    Señal        : %d%% (RSSI: %d dBm)\n\n", w.SignalPct, w.RSSI)

	fmt.Println("[2] AUDITORÍA DE CANALES Y REDES VECINAS")
	if len(a.Neighbors) <= 1 {
		fmt.Println("    Solo se detectó 1 red visible (activa Ubicación en Windows para ver vecinas).")
	} else {
		fmt.Printf("    Redes / BSSIDs detectados: %d\n", len(a.Neighbors))
		for _, ap := range a.Neighbors {
			tag := ""
			if ap.BSSID == w.BSSID {
				tag = " <-- TU RED (actual)"
			} else if ap.IsOwn {
				tag = " <-- TU ROUTER (otra banda)"
			}
			fmt.Printf("    - %-22s | %-7s | Ch %3d | %3d%% | %-8s%s\n",
				truncate(ap.SSID, 22), ap.Band, ap.Channel, ap.SignalPct, ap.RadioType, tag)
		}
	}

	fmt.Println("\n    Congestión por canal (menor puntaje = más libre):")
	fmt.Print("      2.4 GHz: ")
	for _, s := range a.Scores24 {
		fmt.Printf("[Ch %d: %.0f (%d APs)] ", s.Channel, s.Score, s.APCount)
	}
	fmt.Printf("\n      5 GHz  : ")
	for _, s := range a.Scores5 {
		fmt.Printf("[Ch %d: %.0f] ", s.Channel, s.Score)
	}
	fmt.Printf("\n    -> Mejor canal 2.4 GHz: %d (20 MHz) | Mejor canal 5 GHz: %d (80 MHz, no-DFS)\n\n",
		a.BestChannel24, a.BestChannel5)
}
