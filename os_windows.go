//go:build windows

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
	"syscall"
	"time"
	"unsafe"
)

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

func triggerWindowsWlanScan() {
	wlanapi := syscall.NewLazyDLL("wlanapi.dll")
	wlanOpenHandle := wlanapi.NewProc("WlanOpenHandle")
	wlanCloseHandle := wlanapi.NewProc("WlanCloseHandle")
	wlanEnumInterfaces := wlanapi.NewProc("WlanEnumInterfaces")
	wlanScan := wlanapi.NewProc("WlanScan")
	wlanFreeMemory := wlanapi.NewProc("WlanFreeMemory")

	var negotiated uint32
	var handle syscall.Handle
	r, _, _ := wlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&handle)))
	if r != 0 || handle == 0 {
		return
	}
	defer wlanCloseHandle.Call(uintptr(handle), 0)

	var listPtr uintptr
	r, _, _ = wlanEnumInterfaces.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&listPtr)))
	if r != 0 || listPtr == 0 {
		return
	}
	defer wlanFreeMemory.Call(listPtr)

	// WLAN_INTERFACE_INFO_LIST: dwNumberOfItems (uint32), dwIndex (uint32), InterfaceInfo[0].InterfaceGuid (16 bytes)
	numItems := *(*uint32)(unsafe.Pointer(listPtr))
	if numItems == 0 {
		return
	}
	guidPtr := listPtr + 8
	_, _, _ = wlanScan.Call(uintptr(handle), guidPtr, 0, 0, 0)
	time.Sleep(1500 * time.Millisecond)
}

func scanWifiNetworks(own WifiInterface) ([]NeighborAP, error) {
	triggerWindowsWlanScan()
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

func getSystemDNSServers(ifaceName string) []string {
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

func applySystemDNS(ifaceName string, mode string, servers []string) error {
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

	if _, err := runCmd("cmd", "/c", joined); err == nil {
		return nil
	}
	psArg := strings.ReplaceAll(joined, "'", "''")
	psCmd := fmt.Sprintf("Start-Process cmd -ArgumentList '/c %s' -Verb RunAs -Wait -WindowStyle Hidden", psArg)
	out, err := runCmd("powershell", "-NoProfile", "-Command", psCmd)
	if err != nil {
		return fmt.Errorf("no se pudo aplicar DNS (¿se canceló UAC?): %v %s", err, strings.TrimSpace(out))
	}
	return nil
}

func pingOnce(target string, timeoutMs int) (float64, bool) {
	cmd := exec.Command("ping", "-n", "1", "-w", strconv.Itoa(timeoutMs), target)
	hideChildWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, false
	}
	re := regexp.MustCompile(`(?i)(?:tiempo|time)[=<]\s*(\d+(?:\.\d+)?)\s*ms`)
	if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
		v, _ := strconv.ParseFloat(m[1], 64)
		return v, true
	}
	return 1, true
}

func getARPTable(prefix string) []Device {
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
		devices = append(devices, Device{
			IP:       devIP,
			MAC:      mac,
			Vendor:   lookupVendor(mac, isRand),
			IsRandom: isRand,
		})
	}
	return devices
}

func getDefaultGateway() string {
	out, err := runCmd("route", "print", "0.0.0.0")
	if err == nil {
		re := regexp.MustCompile(`0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`)
		if m := re.FindStringSubmatch(out); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}
