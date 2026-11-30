package discovery

import (
	"dlink-monitor/snmp"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

type Topology struct {
	Client       *snmp.Client
	Roots        []*snmp.SwitchInfo          `json:"roots"`
	AllSwitches  map[string]*snmp.SwitchInfo `json:"all_switches"`
	SeedIPs      []string
	Community    string
	MaxDepth     int
	AutoDiscover bool
	mu           sync.RWMutex
	lastUpdate   time.Time
}

func NewTopology(community string, seedIPs []string) *Topology {
	return &Topology{
		Client:       snmp.NewClient(community),
		AllSwitches:  make(map[string]*snmp.SwitchInfo),
		SeedIPs:      seedIPs,
		Community:    community,
		MaxDepth:     5,
		AutoDiscover: true,
	}
}

func (t *Topology) SetSeedIPs(ips []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.SeedIPs = ips
}

func (t *Topology) ForEachSwitch(fn func(*snmp.SwitchInfo)) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, sw := range t.AllSwitches {
		fn(sw)
	}
}

func (t *Topology) Refresh() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.SeedIPs) == 0 {
		log.Println("Нет IP для опроса")
		return nil
	}

	log.Println("=== Начало опроса сети ===")
	start := time.Now()

	visited := make(map[string]bool)
	t.AllSwitches = make(map[string]*snmp.SwitchInfo)
	t.Roots = nil

	var wg sync.WaitGroup
	results := make(chan *snmp.SwitchInfo, len(t.SeedIPs))

	for _, ip := range t.SeedIPs {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			info, err := t.Client.PollSwitch(addr)
			if err != nil {
				log.Printf("Ошибка опроса %s: %v", addr, err)
			}
			if info != nil {
				results <- info
			}
		}(ip)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	for info := range results {
		t.AllSwitches[info.IP] = info
		visited[info.IP] = true
	}

	if t.AutoDiscover {
		t.discoverRecursive(visited, 0)
	}

	t.buildTree()
	t.lastUpdate = time.Now()
	log.Printf("=== Опрос завершён за %v, найдено %d коммутаторов ===", time.Since(start), len(t.AllSwitches))
	return nil
}

func (t *Topology) discoverRecursive(visited map[string]bool, depth int) {
	if depth >= t.MaxDepth {
		return
	}

	var newIPs []string
	for _, sw := range t.AllSwitches {
		for _, n := range sw.Neighbors {
			if n.RemoteIP != "" && !visited[n.RemoteIP] && n.IsDLlink {
				newIPs = append(newIPs, n.RemoteIP)
				visited[n.RemoteIP] = true
			}
		}
	}

	if len(newIPs) == 0 {
		return
	}

	log.Printf("Обнаружено %d новых коммутаторов на глубине %d", len(newIPs), depth+1)

	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, ip := range newIPs {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			info, err := t.Client.PollSwitch(addr)
			if err != nil {
				log.Printf("Ошибка опроса %s: %v", addr, err)
				return
			}
			if info == nil {
				return
			}
			mu.Lock()
			t.AllSwitches[addr] = info
			mu.Unlock()
		}(ip)
	}
	wg.Wait()

	t.discoverRecursive(visited, depth+1)
}

func (t *Topology) buildTree() {
	for _, sw := range t.AllSwitches {
		sw.Children = nil
	}

	isChild := make(map[string]bool)

	for _, sw := range t.AllSwitches {
		for _, n := range sw.Neighbors {
			if n.RemoteIP == "" {
				continue
			}
			child, ok := t.AllSwitches[n.RemoteIP]
			if !ok || child == sw {
				continue
			}
			alreadyAdded := false
			for _, existing := range sw.Children {
				if existing.IP == child.IP {
					alreadyAdded = true
					break
				}
			}
			if !alreadyAdded {
				sw.Children = append(sw.Children, child)
				isChild[child.IP] = true
			}
		}
	}

	t.Roots = nil
	for _, ip := range t.SeedIPs {
		if sw, ok := t.AllSwitches[ip]; ok && !isChild[ip] {
			t.Roots = append(t.Roots, sw)
		}
	}

	if len(t.Roots) == 0 && len(t.SeedIPs) > 0 {
		if sw, ok := t.AllSwitches[t.SeedIPs[0]]; ok {
			t.Roots = append(t.Roots, sw)
		}
	}
}

func (t *Topology) GetSnapshot() *TopologySnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()

	snap := &TopologySnapshot{
		Roots:      t.Roots,
		UpdatedAt:  t.lastUpdate,
		TotalPorts: 0,
		Anomalies:  make([]AnomalyReport, 0),
		Uplinks:    make([]UplinkReport, 0),
	}

	for _, sw := range t.AllSwitches {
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
	Roots      []*snmp.SwitchInfo `json:"roots"`
	UpdatedAt  time.Time          `json:"updated_at"`
	TotalPorts int                `json:"total_ports"`
	Anomalies  []AnomalyReport    `json:"anomalies"`
	Uplinks    []UplinkReport     `json:"uplinks"`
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
