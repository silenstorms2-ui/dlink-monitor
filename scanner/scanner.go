package scanner

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

type Device struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	SysName  string `json:"sys_name"`
	SysDescr string `json:"sys_descr"`
	Model    string `json:"model"`
	ObjectID string `json:"object_id"`
	IsDLink  bool   `json:"is_dlink"`
	IsSwitch bool   `json:"is_switch"`
	Error    string `json:"error,omitempty"`
}

type Scanner struct {
	Community   string
	Version     gosnmp.SnmpVersion
	Timeout     time.Duration
	Retries     int
	Concurrency int
}

func NewScanner(community string) *Scanner {
	return &Scanner{
		Community:   community,
		Version:     gosnmp.Version2c,
		Timeout:     3 * time.Second,
		Retries:     1,
		Concurrency: 50,
	}
}

// ParseTargets разбирает строку целей: "192.168.1.1", "192.168.1.0/24", "192.168.1.1-192.168.1.50"
func (s *Scanner) ParseTargets(input string) ([]string, error) {
	var allIPs []string
	parts := strings.Split(input, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "/") {
			ips, err := getIPsFromCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("ошибка CIDR %s: %w", part, err)
			}
			allIPs = append(allIPs, ips...)
		} else if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			startIP := strings.TrimSpace(rangeParts[0])
			endIP := strings.TrimSpace(rangeParts[1])
			ips, err := getIPsFromRange(startIP, endIP)
			if err != nil {
				return nil, fmt.Errorf("ошибка диапазона %s: %w", part, err)
			}
			allIPs = append(allIPs, ips...)
		} else {
			if net.ParseIP(part) != nil {
				allIPs = append(allIPs, part)
			} else {
				return nil, fmt.Errorf("неверный IP: %s", part)
			}
		}
	}

	// Убираем дубликаты
	seen := make(map[string]bool)
	var unique []string
	for _, ip := range allIPs {
		if !seen[ip] {
			seen[ip] = true
			unique = append(unique, ip)
		}
	}

	return unique, nil
}

func (s *Scanner) ScanTargets(input string) ([]*Device, error) {
	ips, err := s.ParseTargets(input)
	if err != nil {
		return nil, err
	}
	log.Printf("Сканирование %d адресов...", len(ips))
	return s.ScanIPs(ips)
}

func (s *Scanner) ScanSubnet(cidr string) ([]*Device, error) {
	ips, err := getIPsFromCIDR(cidr)
	if err != nil {
		return nil, err
	}
	return s.ScanIPs(ips)
}

func (s *Scanner) ScanRange(startIP, endIP string) ([]*Device, error) {
	ips, err := getIPsFromRange(startIP, endIP)
	if err != nil {
		return nil, err
	}
	return s.ScanIPs(ips)
}

func (s *Scanner) ScanIPs(ips []string) ([]*Device, error) {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		devices []*Device
		sem     = make(chan struct{}, s.Concurrency)
	)

	total := len(ips)
	done := 0
	var doneMu sync.Mutex

	ticker := time.NewTicker(5 * time.Second)
	stopTicker := make(chan bool)
	go func() {
		for {
			select {
			case <-ticker.C:
				doneMu.Lock()
				d := done
				doneMu.Unlock()
				mu.Lock()
				found := len(devices)
				mu.Unlock()
				log.Printf("  Прогресс: %d/%d (%.0f%%) | Найдено: %d", d, total, float64(d)/float64(total)*100, found)
			case <-stopTicker:
				return
			}
		}
	}()

	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() { doneMu.Lock(); done++; doneMu.Unlock() }()

			dev := s.probeSNMP(addr)
			if dev != nil {
				mu.Lock()
				devices = append(devices, dev)
				mu.Unlock()
			}
		}(ip)
	}

	wg.Wait()
	close(stopTicker)
	ticker.Stop()

	var dlinkDevices []*Device
	for _, d := range devices {
		if d.IsDLink {
			dlinkDevices = append(dlinkDevices, d)
		}
	}

	log.Printf("Сканирование завершено. D-Link найдено: %d", len(dlinkDevices))
	return dlinkDevices, nil
}

func (s *Scanner) probeSNMP(ip string) *Device {
	params := &gosnmp.GoSNMP{
		Target:    ip,
		Port:      161,
		Community: s.Community,
		Version:   s.Version,
		Timeout:   s.Timeout,
		Retries:   s.Retries,
		MaxOids:   10,
	}

	err := params.Connect()
	if err != nil {
		return nil
	}
	defer params.Conn.Close()

	oids := []string{
		".1.3.6.1.2.1.1.1.0",
		".1.3.6.1.2.1.1.2.0",
		".1.3.6.1.2.1.1.5.0",
	}

	result, err := params.Get(oids)
	if err != nil {
		return nil
	}

	dev := &Device{IP: ip}
	for _, v := range result.Variables {
		switch v.Name {
		case ".1.3.6.1.2.1.1.1.0":
			dev.SysDescr = pduToString(v)
		case ".1.3.6.1.2.1.1.2.0":
			dev.ObjectID = pduToString(v)
		case ".1.3.6.1.2.1.1.5.0":
			dev.SysName = pduToString(v)
		}
	}

	dev.IsDLink = isDLinkDevice(dev.SysDescr, dev.ObjectID, dev.SysName)
	dev.Model = extractDLinkModel(dev.SysDescr)
	dev.IsSwitch = isSwitch(dev.SysDescr, dev.ObjectID)
	s.tryGetMAC(params, dev)

	return dev
}

func (s *Scanner) tryGetMAC(params *gosnmp.GoSNMP, dev *Device) {
	result, err := params.Get([]string{".1.3.6.1.2.1.2.2.1.6.1"})
	if err == nil && len(result.Variables) > 0 {
		v := result.Variables[0]
		if v.Type == gosnmp.OctetString {
			b := v.Value.([]byte)
			if len(b) == 6 {
				dev.MAC = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
			}
		}
	}
}

func isDLinkDevice(sysDescr, objectID, sysName string) bool {
	all := strings.ToLower(sysDescr + " " + objectID + " " + sysName)
	if strings.Contains(objectID, ".1.3.6.1.4.1.171") {
		return true
	}
	keywords := []string{"d-link", "dlink", "dgs-", "des-", "dws-", "dvg-", "dir-", "dsl-", "dwl-", "dap-"}
	for _, kw := range keywords {
		if strings.Contains(all, kw) {
			return true
		}
	}
	return false
}

func extractDLinkModel(sysDescr string) string {
	lower := strings.ToLower(sysDescr)
	models := []string{
		"DGS-3630", "DGS-3620", "DGS-3420", "DGS-3130", "DGS-3120",
		"DGS-3000", "DGS-1510", "DGS-1210", "DGS-1100",
		"DGS-3627G", "DGS-3612G", "DGS-3426", "DGS-3224TGR",
		"DES-3200", "DES-3526", "DES-3550", "DES-1210",
	}
	for _, m := range models {
		idx := strings.Index(lower, strings.ToLower(m))
		if idx >= 0 {
			end := idx + len(m)
			for end < len(sysDescr) && sysDescr[end] != ' ' && sysDescr[end] != ',' {
				end++
			}
			return sysDescr[idx:end]
		}
	}
	parts := strings.Fields(sysDescr)
	if len(parts) > 0 {
		return parts[0]
	}
	return "Unknown"
}

func isSwitch(sysDescr, objectID string) bool {
	lower := strings.ToLower(sysDescr + " " + objectID)
	return strings.Contains(lower, "dgs") || strings.Contains(lower, "des") || strings.Contains(lower, "switch")
}

func getIPsFromCIDR(cidr string) ([]string, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for current := ip.Mask(ipNet.Mask); ipNet.Contains(current); incIP(current) {
		ips = append(ips, current.String())
	}
	ones, bits := ipNet.Mask.Size()
	if bits-ones >= 2 && len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func getIPsFromRange(startStr, endStr string) ([]string, error) {
	start := net.ParseIP(startStr).To4()
	end := net.ParseIP(endStr).To4()
	if start == nil || end == nil {
		return nil, fmt.Errorf("неверный формат IP")
	}
	var ips []string
	current := make(net.IP, 4)
	copy(current, start)
	for ; !ipGreaterThan(current, end); incIP(current) {
		ips = append(ips, current.String())
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func ipGreaterThan(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	for i := 0; i < 4; i++ {
		if a4[i] > b4[i] {
			return true
		}
		if a4[i] < b4[i] {
			return false
		}
	}
	return false
}

func pduToString(pdu gosnmp.SnmpPDU) string {
	if pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance {
		return ""
	}
	switch pdu.Type {
	case gosnmp.OctetString:
		return string(pdu.Value.([]byte))
	case gosnmp.ObjectIdentifier:
		return pdu.Value.(string)
	default:
		return fmt.Sprintf("%v", pdu.Value)
	}
}

func FormatScanResults(devices []*Device) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("\n╔════════════════════════════════════════════════════════════════════╗\n"))
	sb.WriteString(fmt.Sprintf("║              Найдено D-Link устройств: %-26d║\n", len(devices)))
	sb.WriteString(fmt.Sprintf("╠════════════════════════════════════════════════════════════════════╣\n"))
	sb.WriteString(fmt.Sprintf("║ %-15s │ %-17s │ %-15s │ %-10s ║\n", "IP", "MAC", "Модель", "Имя"))
	sb.WriteString(fmt.Sprintf("╠════════════════════════════════════════════════════════════════════╣\n"))
	for _, d := range devices {
		mac := d.MAC
		if mac == "" {
			mac = "-"
		}
		name := d.SysName
		if name == "" {
			name = "-"
		}
		if len(name) > 10 {
			name = name[:10]
		}
		icon := "🔄"
		if d.IsSwitch {
			icon = "🔀"
		}
		sb.WriteString(fmt.Sprintf("║ %s %-13s │ %-17s │ %-15s │ %-10s ║\n", icon, d.IP, mac, d.Model, name))
	}
	sb.WriteString(fmt.Sprintf("╚════════════════════════════════════════════════════════════════════╝\n"))
	return sb.String()
}

func GetSeedIPs(devices []*Device) []string {
	var ips []string
	for _, d := range devices {
		ips = append(ips, d.IP)
	}
	return ips
}
