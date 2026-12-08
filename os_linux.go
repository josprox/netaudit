//go:build linux

package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func getWifiInterface() (WifiInterface, error) {
	// Intentar con nmcli (NetworkManager)
	out, err := runCmd("nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,RATE,SIGNAL,SECURITY", "dev", "wifi")
	if err == nil && out != "" {
		scanner := bufio.NewScanner(strings.NewReader(out))
		for scanner.Scan() {
			fields := splitNmcliEscaped(scanner.Text())
			if len(fields) >= 7 && (fields[0] == "yes" || fields[0] == "sí") {
				ch, _ := strconv.Atoi(fields[3])
				sig, _ := strconv.Atoi(fields[5])
				rateNum := extractLeadingInt(fields[4])
				band := "2.4 GHz"
				if ch > 14 {
					band = "5 GHz"
				}
				return WifiInterface{
					SSID:      fields[1],
					BSSID:     strings.ToLower(fields[2]),
					Channel:   ch,
					Band:      band,
					RxMbps:    rateNum,
					TxMbps:    rateNum,
					SignalPct: sig,
					Auth:      fields[6],
					RadioType: "Wi-Fi",
				}, nil
			}
		}
	}
	return WifiInterface{}, fmt.Errorf("no se detectó interfaz Wi-Fi activa vía nmcli")
}

func scanWifiNetworks(own WifiInterface) ([]NeighborAP, error) {
	out, err := runCmd("nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,RATE", "dev", "wifi", "list")
	if err != nil {
		return nil, err
	}
	ownPrefix := ""
	if len(own.BSSID) >= 14 {
		ownPrefix = own.BSSID[:14]
	}

	var aps []NeighborAP
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		fields := splitNmcliEscaped(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		ssid := fields[0]
		if ssid == "" {
			ssid = "(oculta)"
		}
		bssid := strings.ToLower(fields[1])
		ch, _ := strconv.Atoi(fields[2])
		sig, _ := strconv.Atoi(fields[3])
		band := "2.4 GHz"
		if ch > 14 {
			band = "5 GHz"
		}
		isOwn := bssid == own.BSSID || (ownPrefix != "" && strings.HasPrefix(bssid, ownPrefix))
		aps = append(aps, NeighborAP{
			SSID:      ssid,
			BSSID:     bssid,
			Channel:   ch,
			SignalPct: sig,
			Band:      band,
			RadioType: "Wi-Fi",
			IsOwn:     isOwn,
		})
	}
	sort.Slice(aps, func(i, j int) bool {
		return aps[i].SignalPct > aps[j].SignalPct
	})
	return aps, nil
}

func getSystemDNSServers(ifaceName string) []string {
	var res []string
	seen := map[string]bool{}
	re := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

	if out, err := runCmd("nmcli", "dev", "show", ifaceName); err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "DNS") {
				for _, m := range re.FindAllString(line, -1) {
					if !seen[m] {
						seen[m] = true
						res = append(res, m)
					}
				}
			}
		}
	}
	if len(res) > 0 {
		return res
	}
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver ") {
				for _, m := range re.FindAllString(line, -1) {
					if !seen[m] {
						seen[m] = true
						res = append(res, m)
					}
				}
			}
		}
	}
	return res
}

func applySystemDNS(ifaceName string, mode string, servers []string) error {
	// Obtener nombre de conexión activa de NetworkManager
	conOut, err := runCmd("nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active")
	if err != nil {
		return fmt.Errorf("nmcli requerido para cambiar DNS automáticamente en Linux: %v", err)
	}
	conName := ""
	for _, line := range strings.Split(conOut, "\n") {
		parts := splitNmcliEscaped(line)
		if len(parts) >= 2 && (parts[1] == ifaceName || ifaceName == "") {
			conName = parts[0]
			break
		}
	}
	if conName == "" {
		return fmt.Errorf("no se encontró conexión activa en nmcli para %s", ifaceName)
	}

	var args []string
	if mode == "auto" || len(servers) == 0 {
		args = []string{"con", "mod", conName, "ipv4.ignore-auto-dns", "no", "ipv4.dns", ""}
	} else {
		for _, s := range servers {
			ip := net.ParseIP(strings.TrimSpace(s))
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("IP DNS inválida: %s", s)
			}
		}
		args = []string{"con", "mod", conName, "ipv4.ignore-auto-dns", "yes", "ipv4.dns", strings.Join(servers, " ")}
	}
	if _, err := runCmd("nmcli", args...); err != nil {
		return err
	}
	_, err = runCmd("nmcli", "con", "up", conName)
	return err
}

func pingOnce(target string, timeoutMs int) (float64, bool) {
	sec := timeoutMs / 1000
	if sec < 1 {
		sec = 1
	}
	out, err := exec.Command("ping", "-c", "1", "-W", strconv.Itoa(sec), target).CombinedOutput()
	if err != nil {
		return 0, false
	}
	re := regexp.MustCompile(`time=([\d.]+)\s*ms`)
	if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v, true
	}
	return 1, true
}

func getARPTable(prefix string) []Device {
	var devices []Device
	seen := map[string]bool{}

	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			devIP := fields[0]
			mac := strings.ToLower(fields[3])
			if !strings.HasPrefix(devIP, prefix) || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
				continue
			}
			if seen[devIP] {
				continue
			}
			seen[devIP] = true
			isRand := isLocallyAdministeredMAC(mac)
			devices = append(devices, Device{
				IP:       devIP,
				MAC:      mac,
				Vendor:   lookupVendor(mac, isRand),
				IsRandom: isRand,
			})
		}
	}
	return devices
}

func splitNmcliEscaped(line string) []string {
	var fields []string
	var cur strings.Builder
	escaped := false
	for _, r := range line {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == ':' {
			fields = append(fields, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	fields = append(fields, cur.String())
	return fields
}

func extractLeadingInt(s string) int {
	re := regexp.MustCompile(`\d+`)
	if m := re.FindString(s); m != "" {
		v, _ := strconv.Atoi(m)
		return v
	}
	return 0
}

func getDefaultGateway() string {
	if out, err := runCmd("ip", "route", "show", "default"); err == nil {
		re := regexp.MustCompile(`default\s+via\s+(\d+\.\d+\.\d+\.\d+)`)
		if m := re.FindStringSubmatch(out); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}
