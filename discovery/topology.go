package discovery

import (
	"dlink-monitor/snmp"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"
)

// MACLink — MAC устройства-соседа виден в FDB локального свича на конкретном порту
type MACLink struct {
	SwitchIP     string `json:"switch_ip"`
	SwitchName   string `json:"switch_name"`
	PortIndex    int    `json:"port_index"`
	NeighborIP   string `json:"neighbor_ip"`
	NeighborName string `json:"neighbor_name"`
	NeighborMAC  string `json:"neighbor_mac"`
	MACCount     int    `json:"mac_count"`
}

type Topology struct {
	Client       *snmp.Client
	Roots        []*snmp.SwitchInfo
	AllSwitches  map[string]*snmp.SwitchInfo
	SeedIPs      []string
	Community    string
	MaxDepth     int
	AutoDiscover bool

	Labels       map[string]string          // ip → пользовательская метка (15 симв.)
	KnownDevices map[string]InventoryDevice // ip → паспорт устройства (для save/load и MAC-матчинга)
	MACLinks     []MACLink

	mu         sync.RWMutex
	lastUpdate time.Time
}

func NewTopology(community string, seedIPs []string) *Topology {
	return &Topology{
		Client:       snmp.NewClient(community),
		AllSwitches:  make(map[string]*snmp.SwitchInfo),
		SeedIPs:      seedIPs,
		Community:    community,
		MaxDepth:     5,
		AutoDiscover: true,
		Labels:       make(map[string]string),
		KnownDevices: make(map[string]InventoryDevice),
	}
}

func (t *Topology) SetSeedIPs(ips []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := make(map[string]bool)
	var uniq []string
	for _, ip := range ips {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			uniq = append(uniq, ip)
		}
	}
	t.SeedIPs = uniq
}

func (t *Topology) ForEachSwitch(fn func(*snmp.SwitchInfo)) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, sw := range t.AllSwitches {
		fn(sw)
	}
}

func sortedIPs(m map[string]*snmp.SwitchInfo) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func normMAC(m string) string { return strings.ToLower(strings.TrimSpace(m)) }

// Refresh: опрашиваем БЕЗ удержания лока, готовые результаты подменяем атомарно.
func (t *Topology) Refresh() error {
	t.mu.RLock()
	seeds := append([]string(nil), t.SeedIPs...)
	auto, maxDepth := t.AutoDiscover, t.MaxDepth
	labels := make(map[string]string, len(t.Labels))
	for k, v := range t.Labels {
		labels[k] = v
	}
	known := make(map[string]InventoryDevice, len(t.KnownDevices))
	for k, v := range t.KnownDevices {
		known[k] = v
	}
	t.mu.RUnlock()

	if len(seeds) == 0 {
		log.Println("Нет IP для опроса")
		return nil
	}
	log.Println("=== Начало опроса сети ===")
	start := time.Now()

	all := make(map[string]*snmp.SwitchInfo)
	visited := make(map[string]bool)
	t.pollBatch(seeds, all, visited)
	if auto {
		t.discover(all, visited, 0, maxDepth)
	}

	// MAC из инвентаря (устройства, которые ещё не опрошены, но MAC известен)
	extraMACs := make(map[string]string)
	for ip, d := range known {
		if d.MAC != "" {
			extraMACs[normMAC(d.MAC)] = ip
		}
	}
	links := buildMACLinks(all, extraMACs)
	roots := buildTree(all, seeds, links)

	for ip, sw := range all {
		if l, ok := labels[ip]; ok {
			sw.Label = l
		}
		if sw.MAC == "" {
			if d, ok := known[ip]; ok {
				sw.MAC = d.MAC
			}
		}
	}

	t.mu.Lock()
	t.AllSwitches = all
	t.Roots = roots
	t.MACLinks = links
	t.lastUpdate = time.Now()
	for ip, sw := range all {
		d := t.KnownDevices[ip]
		d.IP = ip
		if sw.MAC != "" {
			d.MAC = sw.MAC
		}
		if sw.SysName != "" {
			d.SysName = sw.SysName
		}
		if sw.Model != "" {
			d.Model = sw.Model
		}
		if l, ok := t.Labels[ip]; ok {
			d.Label = l
		}
		t.KnownDevices[ip] = d
	}
	t.mu.Unlock()

	log.Printf("=== Опрос завершён за %v: %d коммутаторов, %d MAC-связей ===",
		time.Since(start), len(all), len(links))
	return nil
}

func (t *Topology) pollBatch(ips []string, all map[string]*snmp.SwitchInfo, visited map[string]bool) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 16)
	for _, ip := range ips {
		if ip == "" || visited[ip] {
			continue
		}
		visited[ip] = true
		wg.Add(1)
		sem <- struct{}{}
		go func(addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[%s] паника при опросе (пропущен): %v", addr, r)
				}
			}()
			info, err := t.Client.PollSwitch(addr)
			if err != nil {
				log.Printf("Ошибка опроса %s: %v", addr, err)
			}
			if info != nil {
				mu.Lock()
				all[addr] = info
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
}

func (t *Topology) discover(all map[string]*snmp.SwitchInfo, visited map[string]bool, depth, maxDepth int) {
	if depth >= maxDepth {
		return
	}
	var newIPs []string
	for _, ip := range sortedIPs(all) {
		for _, n := range all[ip].Neighbors {
			if n.RemoteIP != "" && !visited[n.RemoteIP] && n.IsDLlink {
				newIPs = append(newIPs, n.RemoteIP)
			}
		}
	}
	if len(newIPs) == 0 {
		return
	}
	log.Printf("Обнаружено %d новых коммутаторов на глубине %d", len(newIPs), depth+1)
	t.pollBatch(newIPs, all, visited)
	t.discover(all, visited, depth+1, maxDepth)
}

// buildMACLinks: строим карту MAC→IP по базовым MAC, MAC портов и LLDP ChassisID,
// затем ищем эти MAC в FDB каждого свича. Для пары (A,B) выбираем порт A с
// минимальным числом MAC — он ближе всего к реальному линку.
func buildMACLinks(all map[string]*snmp.SwitchInfo, extra map[string]string) []MACLink {
	owners := make(map[string]string)
	for m, ip := range extra {
		owners[m] = ip
	}
	for _, ip := range sortedIPs(all) {
		sw := all[ip]
		if sw.MAC != "" {
			owners[normMAC(sw.MAC)] = ip
		}
		for _, p := range sw.Ports {
			if p.MACAddress != "" {
				owners[normMAC(p.MACAddress)] = ip
			}
		}
		for _, n := range sw.Neighbors {
			if n.RemoteIP != "" && strings.Contains(n.ChassisID, ":") {
				owners[normMAC(n.ChassisID)] = n.RemoteIP
			}
		}
	}

	best := make(map[string]MACLink)
	for _, aIP := range sortedIPs(all) {
		sw := all[aIP]
		seen := make(map[int]map[string]bool)
		for i := range sw.Ports {
			p := &sw.Ports[i]
			if p.OperStatus != 1 {
				continue
			}
			for _, m := range p.MACList {
				bIP, ok := owners[normMAC(m)]
				if !ok || bIP == aIP {
					continue
				}
				if _, exists := all[bIP]; !exists {
					continue
				}
				if seen[p.Index] == nil {
					seen[p.Index] = make(map[string]bool)
				}
				if !seen[p.Index][bIP] {
					seen[p.Index][bIP] = true
					p.LearnedDevices = append(p.LearnedDevices, bIP)
				}
				k := aIP + "|" + bIP
				if cur, ok := best[k]; !ok || p.MACCount < cur.MACCount {
					best[k] = MACLink{
						SwitchIP: aIP, SwitchName: sw.SysName,
						PortIndex: p.Index, NeighborIP: bIP, NeighborName: all[bIP].SysName,
						NeighborMAC: m, MACCount: p.MACCount,
					}
				}
			}
		}
	}

	links := make([]MACLink, 0, len(best))
	for _, l := range best {
		links = append(links, l)
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].MACCount != links[j].MACCount {
			return links[i].MACCount < links[j].MACCount
		}
		if links[i].SwitchIP != links[j].SwitchIP {
			return links[i].SwitchIP < links[j].SwitchIP
		}
		return links[i].NeighborIP < links[j].NeighborIP
	})
	return links
}

// buildTree: сначала LLDP-связи, затем MAC-связи для «сирот». Защита от циклов.
func buildTree(all map[string]*snmp.SwitchInfo, seeds []string, links []MACLink) []*snmp.SwitchInfo {
	for _, sw := range all {
		sw.Children = nil
	}
	parent := make(map[string]string)

	attach := func(aIP, bIP string) {
		a, b := all[aIP], all[bIP]
		if a == nil || b == nil || aIP == bIP {
			return
		}
		if _, ok := parent[bIP]; ok {
			return // у B уже есть родитель
		}
		for cur := aIP; cur != ""; cur = parent[cur] {
			if cur == bIP {
				return // цикл
			}
		}
		a.Children = append(a.Children, b)
		parent[bIP] = aIP
	}

	for _, ip := range sortedIPs(all) {
		for _, n := range all[ip].Neighbors {
			if n.RemoteIP != "" {
				attach(ip, n.RemoteIP)
			}
		}
	}
	for _, l := range links { // отсортированы по MACCount: более «прямые» раньше
		attach(l.SwitchIP, l.NeighborIP)
	}

	var roots []*snmp.SwitchInfo
	added := make(map[string]bool)
	for _, ip := range seeds {
		if sw, ok := all[ip]; ok && parent[ip] == "" && !added[ip] {
			roots = append(roots, sw)
			added[ip] = true
		}
	}
	for _, ip := range sortedIPs(all) {
		if parent[ip] == "" && !added[ip] {
			roots = append(roots, all[ip])
			added[ip] = true
		}
	}
	return roots
}

func (t *Topology) GetSnapshot() *TopologySnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	snap := &TopologySnapshot{
		Roots:       t.Roots,
		UpdatedAt:   t.lastUpdate,
		DeviceCount: len(t.AllSwitches),
		Anomalies:   make([]AnomalyReport, 0),
		Uplinks:     make([]UplinkReport, 0),
		MACLinks:    append([]MACLink(nil), t.MACLinks...),
	}
	for _, ip := range sortedIPs(t.AllSwitches) {
		sw := t.AllSwitches[ip]
		for _, p := range sw.Ports {
			snap.TotalPorts++
			if p.IsAnomalous {
				snap.Anomalies = append(snap.Anomalies, AnomalyReport{
					SwitchIP: sw.IP, SwitchName: sw.SysName, PortIndex: p.Index,
					PortName: p.Name, Utilization: p.Utilization,
					InRate: p.InRate, OutRate: p.OutRate, PacketRate: p.PacketInRate + p.PacketOutRate,
				})
			}
			if p.HasRouter && p.OperStatus == 1 {
				snap.Uplinks = append(snap.Uplinks, UplinkReport{
					SwitchIP: sw.IP, SwitchName: sw.SysName, PortIndex: p.Index,
					PortName: p.Name, NeighborName: p.NeighborName,
					NeighborIP: p.NeighborIP, MACCount: p.MACCount,
				})
			}
		}
	}
	return snap
}

func (t *Topology) GetSwitch(ip string) (*snmp.SwitchInfo, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	sw, ok := t.AllSwitches[ip]
	return sw, ok
}

type TopologySnapshot struct {
	Roots       []*snmp.SwitchInfo `json:"roots"`
	UpdatedAt   time.Time          `json:"updated_at"`
	TotalPorts  int                `json:"total_ports"`
	DeviceCount int                `json:"device_count"`
	Anomalies   []AnomalyReport    `json:"anomalies"`
	Uplinks     []UplinkReport     `json:"uplinks"`
	MACLinks    []MACLink          `json:"mac_links"`
}

type AnomalyReport struct {
	SwitchIP, SwitchName, PortName           string
	PortIndex                                int
	Utilization, InRate, OutRate, PacketRate float64
}

type UplinkReport struct {
	SwitchIP, SwitchName, PortName, NeighborName, NeighborIP string
	PortIndex, MACCount                                      int
}

func FormatTree(roots []*snmp.SwitchInfo) string {
	var sb strings.Builder
	for i, root := range roots {
		formatNode(&sb, root, "", i == len(roots)-1)
	}
	return sb.String()
}

func formatNode(sb *strings.Builder, sw *snmp.SwitchInfo, prefix string, isLast bool) {
	connector := "├── "
	if isLast {
		connector = "└── "
	}
	status := "OK"
	if sw.Error != "" {
		status = "ERR"
	}
	sb.WriteString(fmt.Sprintf("%s%s[%s] %s (%s) %s", prefix, connector, status, sw.SysName, sw.IP, sw.Model))
	if sw.Label != "" {
		sb.WriteString(fmt.Sprintf(" [%s]", sw.Label))
	}
	if sw.HasCPU {
		sb.WriteString(fmt.Sprintf(" CPU %.0f%%", sw.CPUUsage))
	}
	if sw.HasRAM {
		sb.WriteString(fmt.Sprintf(" RAM %.0f%%", sw.RAMUsage))
	}
	if n := sw.AnomalyCount(); n > 0 {
		sb.WriteString(fmt.Sprintf("  [!] %d аномалий", n))
	}
	sb.WriteString("\n")
	newPrefix := prefix + "│   "
	if isLast {
		newPrefix = prefix + "    "
	}
	for _, p := range sw.Ports {
		if p.OperStatus != 1 {
			continue
		}
		icon := "[ ]"
		switch {
		case p.IsAnomalous:
			icon = "[X]"
		case p.HasRouter:
			icon = "[L]"
		case p.Utilization > 30:
			icon = "[~]"
		}
		sb.WriteString(fmt.Sprintf("%s  %s Порт %d: %.1f%% | Вх: %s/с Исх: %s/с",
			newPrefix, icon, p.Index, p.Utilization, formatBytes(p.InRate), formatBytes(p.OutRate)))
		if p.HasRouter && p.NeighborIP != "" {
			sb.WriteString(fmt.Sprintf(" → %s (%s)", p.NeighborName, p.NeighborIP))
		}
		if len(p.LearnedDevices) > 0 {
			sb.WriteString(fmt.Sprintf(" [MAC видны: %s]", strings.Join(p.LearnedDevices, ", ")))
		}
		sb.WriteString("\n")
	}
	for i, child := range sw.Children {
		formatNode(sb, child, newPrefix, i == len(sw.Children)-1)
	}
}

func formatBytes(bytes float64) string {
	switch {
	case bytes >= 1_000_000_000:
		return fmt.Sprintf("%.2f ГБ", bytes/1_000_000_000)
	case bytes >= 1_000_000:
		return fmt.Sprintf("%.2f МБ", bytes/1_000_000)
	case bytes >= 1_000:
		return fmt.Sprintf("%.2f КБ", bytes/1_000)
	default:
		return fmt.Sprintf("%.0f Б", bytes)
	}
}

// Meta возвращает копию seed-списка и community под read-локом.
func (t *Topology) Meta() ([]string, string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]string(nil), t.SeedIPs...), t.Community
}

// SetCommunity обновляет community и у Topology, и у SNMP-клиента,
// иначе опрос продолжится со старым community.
func (t *Topology) SetCommunity(c string) {
	t.mu.Lock()
	t.Community = c
	t.Client.Community = c
	t.mu.Unlock()
}
