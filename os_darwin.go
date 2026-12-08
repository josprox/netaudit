//go:build darwin

package main

import (
	"bufio"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func getWifiInterface() (WifiInterface, error) {
	out, err := runCmd("system_profiler", "SPAirPortDataType")
	if err != nil && out == "" {
		return WifiInterface{}, err
	}
	var w WifiInterface
	inCurrent := false
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Current Network Information:") {
			inCurrent = true
			continue
		}
		if inCurrent && strings.HasPrefix(line, "Other Local Wi-Fi Networks:") {
			break
		}
		if !inCurrent {
			continue
		}
		if w.SSID == "" && strings.HasSuffix(line, ":") {
			w.SSID = strings.TrimSuffix(line, ":")
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch {
		case key == "bssid":
			w.BSSID = strings.ToLower(val)
		case key == "channel":
			chNum := extractLeadingIntDarwin(val)
			w.Channel = chNum
			if strings.Contains(val, "5GHz") || chNum > 14 {
				w.Band = "5 GHz"
			} else {
				w.Band = "2.4 GHz"
			}
		case key == "phy mode":
			w.RadioType = val
		case key == "security":
			w.Auth = val
		case key == "transmit rate":
			w.TxMbps = extractLeadingIntDarwin(val)
			w.RxMbps = w.TxMbps
		case key == "signal / noise":
			rssi := extractSignedIntDarwin(val)
			w.RSSI = rssi
			w.SignalPct = rssiToPercent(rssi)
		}
	}
	return w, nil
}

func scanWifiNetworks(own WifiInterface) ([]NeighborAP, error) {
	out, err := runCmd("system_profiler", "SPAirPortDataType")
	if err != nil && out == "" {
		return nil, err
	}
	var aps []NeighborAP
	inOthers := false
	var current *NeighborAP
	flush := func() {
		if current != nil {
			aps = append(aps, *current)
		}
		current = nil
	}

	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Other Local Wi-Fi Networks:") {
			inOthers = true
			continue
		}
		if !inOthers {
			continue
		}
		if strings.HasSuffix(line, ":") && !strings.Contains(line, "PHY Mode") && !strings.Contains(line, "Channel") {
			flush()
			ssid := strings.TrimSuffix(line, ":")
			current = &NeighborAP{SSID: ssid}
			continue
		}
		if current == nil {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		switch key {
		case "bssid":
			current.BSSID = strings.ToLower(val)
		case "channel":
			current.Channel = extractLeadingIntDarwin(val)
			if current.Channel > 14 {
				current.Band = "5 GHz"
			} else {
				current.Band = "2.4 GHz"
			}
		case "phy mode":
			current.RadioType = val
		case "signal / noise":
			rssi := extractSignedIntDarwin(val)
			current.SignalPct = rssiToPercent(rssi)
		}
	}
	flush()

	sort.Slice(aps, func(i, j int) bool {
		return aps[i].SignalPct > aps[j].SignalPct
	})
	return aps, nil
}

func getSystemDNSServers(_ string) []string {
	out, _ := runCmd("scutil", "--dns")
	re := regexp.MustCompile(`nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)`)
	seen := map[string]bool{}
	var res []string
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		if len(m) == 2 && !seen[m[1]] {
			seen[m[1]] = true
			res = append(res, m[1])
		}
	}
	return res
}

func applySystemDNS(_ string, mode string, servers []string) error {
	var args []string
	if mode == "auto" || len(servers) == 0 {
		args = []string{"-setdnsservers", "Wi-Fi", "Empty"}
	} else {
		for _, s := range servers {
			ip := net.ParseIP(strings.TrimSpace(s))
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("IP DNS inválida: %s", s)
			}
		}
		args = append([]string{"-setdnsservers", "Wi-Fi"}, servers...)
	}
	if _, err := runCmd("networksetup", args...); err != nil {
		return err
	}
	_, _ = runCmd("dscacheutil", "-flushcache")
	return nil
}

func pingOnce(target string, timeoutMs int) (float64, bool) {
	out, err := exec.Command("ping", "-c", "1", "-W", strconv.Itoa(timeoutMs), target).CombinedOutput()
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
	out, _ := runCmd("arp", "-a")
	re := regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)`)
	var devices []Device
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		m := re.FindStringSubmatch(scanner.Text())
		if len(m) != 3 {
			continue
		}
		devIP := m[1]
		mac := normalizeDarwinMAC(m[2])
		if !strings.HasPrefix(devIP, prefix) || devIP == prefix+"255" || mac == "ff:ff:ff:ff:ff:ff" || mac == "(incomplete)" {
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
	return devices
}

func normalizeDarwinMAC(m string) string {
	parts := strings.Split(strings.ToLower(m), ":")
	if len(parts) != 6 {
		return strings.ToLower(m)
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

func extractLeadingIntDarwin(s string) int {
	re := regexp.MustCompile(`\d+`)
	if m := re.FindString(s); m != "" {
		v, _ := strconv.Atoi(m)
		return v
	}
	return 0
}

func extractSignedIntDarwin(s string) int {
	re := regexp.MustCompile(`-?\d+`)
	if m := re.FindString(s); m != "" {
		v, _ := strconv.Atoi(m)
		return v
	}
	return -60
}

func rssiToPercent(rssi int) int {
	if rssi >= -50 {
		return 100
	}
	if rssi <= -100 {
		return 0
	}
	return 2 * (rssi + 100)
}

func getDefaultGateway() string {
	if out, err := runCmd("route", "-n", "get", "default"); err == nil {
		re := regexp.MustCompile(`gateway:\s*(\d+\.\d+\.\d+\.\d+)`)
		if m := re.FindStringSubmatch(out); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}
