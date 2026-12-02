package snmp

import (
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	OIDSysDescr          = ".1.3.6.1.2.1.1.1.0"
	OIDSysName           = ".1.3.6.1.2.1.1.5.0"
	OIDSysObjectID       = ".1.3.6.1.2.1.1.2.0"
	OIDIfNumber          = ".1.3.6.1.2.1.2.1.0"
	OIDIfDescr           = ".1.3.6.1.2.1.2.2.1.2"
	OIDIfType            = ".1.3.6.1.2.1.2.2.1.3"
	OIDIfSpeed           = ".1.3.6.1.2.1.2.2.1.5"
	OIDIfPhysAddr        = ".1.3.6.1.2.1.2.2.1.6"
	OIDIfAdminStatus     = ".1.3.6.1.2.1.2.2.1.7"
	OIDIfOperStatus      = ".1.3.6.1.2.1.2.2.1.8"
	OIDIfInOctets        = ".1.3.6.1.2.1.2.2.1.10"
	OIDIfOutOctets       = ".1.3.6.1.2.1.2.2.1.16"
	OIDIfInUcastPkts     = ".1.3.6.1.2.1.2.2.1.11"
	OIDIfOutUcastPkts    = ".1.3.6.1.2.1.2.2.1.17"
	OIDIfInErrors        = ".1.3.6.1.2.1.2.2.1.14"
	OIDIfOutErrors       = ".1.3.6.1.2.1.2.2.1.20"
	OIDIfHCInOctets      = ".1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets     = ".1.3.6.1.2.1.31.1.1.1.10"
	OIDIfHCInUcastPkts   = ".1.3.6.1.2.1.31.1.1.1.7"
	OIDIfHCOutUcastPkts  = ".1.3.6.1.2.1.31.1.1.1.11"
	OIDIfHighSpeed       = ".1.3.6.1.2.1.31.1.1.1.15"
	OIDIfAlias           = ".1.3.6.1.2.1.31.1.1.1.18"
	OIDIfInDiscards      = ".1.3.6.1.2.1.2.2.1.13"
	OIDIfOutDiscards     = ".1.3.6.1.2.1.2.2.1.19"
	OIDIfInUnknownProtos = ".1.3.6.1.2.1.2.2.1.15"
	OIDIfCollisions      = ".1.3.6.1.2.1.10.7.2.1.6" // dot3StatsCollisions (для старых DGS)
	OIDLldpRemChassisId  = ".1.0.8802.1.1.2.1.4.1.1.5"
	OIDLldpRemPortId     = ".1.0.8802.1.1.2.1.4.1.1.7"
	OIDLldpRemSysName    = ".1.0.8802.1.1.2.1.4.1.1.9"
	OIDLldpRemSysDesc    = ".1.0.8802.1.1.2.1.4.1.1.10"
	OIDLldpRemManAddr    = ".1.0.8802.1.1.2.1.4.2.1.3"
	OIDLldpLocPortId     = ".1.0.8802.1.1.2.1.3.7.1.3"
	OIDBridgeBaseAddress = ".1.3.6.1.2.1.17.1.1.0" // dot1dBaseBridgeAddress — базовый MAC свича
	OIDHrProcessorLoad   = ".1.3.6.1.2.1.25.3.3.1.2"
	OIDHrStorageDescr    = ".1.3.6.1.2.1.25.2.3.1.3"
	OIDHrStorageSize     = ".1.3.6.1.2.1.25.2.3.1.5"
	OIDHrStorageUsed     = ".1.3.6.1.2.1.25.2.3.1.6"
	OIDEntPhysicalName   = ".1.3.6.1.2.1.47.1.1.1.1.7"
	OIDEntPhySensorValue = ".1.3.6.1.2.1.99.1.1.1.4"

	oidDlinkCPUUtil     = ".1.3.6.1.4.1.171.12.1.1.6" // DLINK-AGENT-MIB: CPU % (DES-3200/3526, DGS-3120/3420/3620...)
	oidDlinkRAMUtil     = ".1.3.6.1.4.1.171.12.1.1.9" // DLINK-AGENT-MIB: DRAM %
	OIDBridgeFdbAddress = ".1.3.6.1.2.1.17.4.3.1.1"
	OIDBridgeFdbPort    = ".1.3.6.1.2.1.17.4.3.1.2"
	OIDBridgeBasePort   = ".1.3.6.1.2.1.17.1.4.1.2"

	OIDDlinkSwModel     = ".1.3.6.1.4.1.171.12.1.1.12.0"
	OIDDlinkLldpEnabled = ".1.3.6.1.4.1.171.12.72.1.1.1.0"
)

type PortStats struct {
	Index           int      `json:"index"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Alias           string   `json:"alias"`
	Speed           uint64   `json:"speed"`
	LearnedDevices  []string `json:"learned_devices,omitempty"` // IP известных свичей, чьи MAC видны за портом
	AdminStatus     int      `json:"admin_status"`
	OperStatus      int      `json:"oper_status"`
	MACAddress      string   `json:"mac_address"`
	InOctets        uint64   `json:"in_octets"`
	OutOctets       uint64   `json:"out_octets"`
	InPackets       uint64   `json:"in_packets"`
	OutPackets      uint64   `json:"out_packets"`
	InErrors        uint64   `json:"in_errors"`
	OutErrors       uint64   `json:"out_errors"`
	InRate          float64  `json:"in_rate"`
	OutRate         float64  `json:"out_rate"`
	PacketInRate    float64  `json:"packet_in_rate"`
	PacketOutRate   float64  `json:"packet_out_rate"`
	Utilization     float64  `json:"utilization"`
	IsAnomalous     bool     `json:"is_anomalous"`
	HasRouter       bool     `json:"has_router"`
	NeighborName    string   `json:"neighbor_name"`
	NeighborIP      string   `json:"neighbor_ip"`
	NeighborPort    string   `json:"neighbor_port"`
	InDiscards      uint64   `json:"in_discards"`
	OutDiscards     uint64   `json:"out_discards"`
	InUnknownProtos uint64   `json:"in_unknown_protos"`
	Collisions      uint64   `json:"collisions"`
	ErrorDetails    []string `json:"error_details"`
	MACCount        int      `json:"mac_count"`
	MACList         []string `json:"mac_list"`

	Timestamp time.Time `json:"timestamp"`
}

type SwitchInfo struct {
	IP        string        `json:"ip"`
	SysName   string        `json:"sys_name"`
	SysDescr  string        `json:"sys_descr"`
	Model     string        `json:"model"`
	ObjectID  string        `json:"object_id"`
	PortCount int           `json:"port_count"`
	Ports     []PortStats   `json:"ports"`
	Neighbors []Neighbor    `json:"neighbors"`
	Children  []*SwitchInfo `json:"children,omitempty"`
	LastPoll  time.Time     `json:"last_poll"`
	MAC       string        `json:"mac"`
	Label     string        `json:"label"`
	CPUUsage  float64       `json:"cpu_usage"`
	RAMUsage  float64       `json:"ram_usage"`
	HasCPU    bool          `json:"has_cpu"`
	HasRAM    bool          `json:"has_ram"`
	Error     string        `json:"error,omitempty"`
}

type Neighbor struct {
	LocalPort  int    `json:"local_port"`
	RemoteName string `json:"remote_name"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort string `json:"remote_port"`
	ChassisID  string `json:"chassis_id"`
	IsDLlink   bool   `json:"is_dlink"`
}

type Client struct {
	Community string
	Port      uint16
	Timeout   time.Duration
	Retries   int
	Version   gosnmp.SnmpVersion
	mu        sync.Mutex
	prevStats map[string]map[int]*PortStats
	prevTime  map[string]time.Time
	noRes     map[string]bool // ip → метрики CPU/RAM не поддерживаются, не опрашиваем повторно
	// в NewClient: noRes: make(map[string]bool),
}

func NewClient(community string) *Client {
	return &Client{
		Community: community,
		Port:      161,
		Timeout:   5 * time.Second,
		Retries:   2,
		Version:   gosnmp.Version2c,
		prevStats: make(map[string]map[int]*PortStats),
		prevTime:  make(map[string]time.Time),
		noRes:     make(map[string]bool), // ← ДОБАВИТЬ
	}
}

func (c *Client) connect(ip string) (*gosnmp.GoSNMP, error) {
	params := &gosnmp.GoSNMP{
		Target:    ip,
		Port:      c.Port,
		Community: c.Community,
		Version:   c.Version,
		Timeout:   c.Timeout,
		Retries:   c.Retries,
		MaxOids:   60,
	}
	err := params.Connect()
	if err != nil {
		return nil, fmt.Errorf("SNMP connect to %s: %w", ip, err)
	}
	return params, nil
}

func getString(pdu *gosnmp.SnmpPacket, oid string) string {
	for _, v := range pdu.Variables {
		if v.Name == oid {
			switch v.Type {
			case gosnmp.OctetString:
				return string(v.Value.([]byte))
			case gosnmp.NoSuchObject, gosnmp.NoSuchInstance:
				return ""
			default:
				return fmt.Sprintf("%v", v.Value)
			}
		}
	}
	return ""
}

func counterDelta(current, previous uint64) uint64 {
	if current >= previous {
		return current - previous
	}
	if previous <= 0xFFFFFFFF { // wrap 32-битного счётчика
		return (0xFFFFFFFF - previous) + current + 1
	}
	return 0 // сброс/перезагрузка 64-битного счётчика — не выдумываем дельту
}

var modelRe = regexp.MustCompile(`(?i)\b((?:DGS|DES|DWS|DVG|DIR|DSL|DWL|DAP)-[A-Z0-9]+(?:-[A-Z0-9]+)*)`)

func extractModel(sysDescr, objectID string) string {
	if m := modelRe.FindString(sysDescr); m != "" {
		return strings.ToUpper(m)
	}
	if parts := strings.Fields(sysDescr); len(parts) > 0 {
		return parts[0]
	}
	return "Unknown"
}

func formatMACBytes(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

// В pollLLDP замени строку записи RemotePort на:
//
//	neighbors[localPort].RemotePort = formatPortID(pdu)
func formatPortID(pdu gosnmp.SnmpPDU) string {
	if b := pduToBytes(pdu); len(b) == 6 {
		return formatMACBytes(b)
	}
	return pduToString(pdu)
}

func (c *Client) pollBaseMAC(conn *gosnmp.GoSNMP, info *SwitchInfo) string {
	if res, err := conn.Get([]string{OIDBridgeBaseAddress}); err == nil {
		for _, v := range res.Variables {
			if v.Type == gosnmp.OctetString {
				if b, ok := v.Value.([]byte); ok && len(b) == 6 {
					return formatMACBytes(b)
				}
			}
		}
	}
	for _, p := range info.Ports {
		if p.MACAddress != "" {
			return p.MACAddress
		}
	}
	return ""
}

func numericPercent(pdu gosnmp.SnmpPDU) (float64, bool) {
	switch pdu.Type {
	case gosnmp.Integer, gosnmp.Gauge32, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Uinteger32:
		v := gosnmp.ToBigInt(pdu.Value).Int64()
		if v >= 0 && v <= 100 {
			return float64(v), true
		}
	}
	return 0, false
}

func numericU64(pdu gosnmp.SnmpPDU) (uint64, bool) {
	switch pdu.Type {
	case gosnmp.Integer, gosnmp.Gauge32, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(pdu.Value).Uint64(), true
	}
	return 0, false
}

func walkFirstPercent(conn *gosnmp.GoSNMP, base string) (float64, bool) {
	var val float64
	var ok bool
	conn.Walk(base, func(pdu gosnmp.SnmpPDU) error {
		if !ok {
			if v, good := numericPercent(pdu); good {
				val, ok = v, true
			}
		}
		return nil
	})
	return val, ok
}

func getPercent(conn *gosnmp.GoSNMP, oid string) (float64, bool) {
	res, err := conn.Get([]string{oid})
	if err != nil {
		return 0, false
	}
	for _, v := range res.Variables {
		if v.Name == oid {
			return numericPercent(v)
		}
	}
	return 0, false
}

// pollResources — каскад источников CPU/RAM. Что не поддержано — показываем "—".
func (c *Client) pollResources(conn *gosnmp.GoSNMP, info *SwitchInfo) {
	c.mu.Lock()
	unsupported := c.noRes[info.IP]
	c.mu.Unlock()
	if unsupported {
		return
	}

	// 1) Приватный DLINK-AGENT-MIB (walk покрывает и скаляр .0, и табличные варианты)
	info.CPUUsage, info.HasCPU = walkFirstPercent(conn, oidDlinkCPUUtil)
	info.RAMUsage, info.HasRAM = walkFirstPercent(conn, oidDlinkRAMUtil)

	// 2) Эвристика для smart-серий (DGS-1100/1210): кандидаты под sysObjectID.
	//    Встречаются на части прошивок; если агент не отвечает — просто пропускаем.
	if strings.HasPrefix(info.ObjectID, ".1.3.6.1.4.1.171.") {
		if !info.HasCPU {
			for _, suf := range []string{".1.1.100.2.0", ".1.1.100.1.0"} {
				if v, ok := getPercent(conn, info.ObjectID+suf); ok {
					info.CPUUsage, info.HasCPU = v, true
					break
				}
			}
		}
		if !info.HasRAM {
			if v, ok := getPercent(conn, info.ObjectID+".1.1.101.2.0"); ok {
				info.RAMUsage, info.HasRAM = v, true
			}
		}
	}

	// 3) HOST-RESOURCES-MIB: hrProcessorLoad (среднее по ядрам)
	if !info.HasCPU {
		var sum float64
		var n int
		conn.Walk(OIDHrProcessorLoad, func(pdu gosnmp.SnmpPDU) error {
			if v, ok := numericPercent(pdu); ok {
				sum += v
				n++
			}
			return nil
		})
		if n > 0 {
			info.CPUUsage, info.HasCPU = sum/float64(n), true
		}
	}

	// 4) ENTITY-SENSOR-MIB: ищем сенсоры с именем CPU / MEM / RAM / DRAM
	if !info.HasCPU || !info.HasRAM {
		names := make(map[int]string)
		conn.Walk(OIDEntPhysicalName, func(pdu gosnmp.SnmpPDU) error {
			if idx := extractIndex(pdu.Name, OIDEntPhysicalName); idx > 0 {
				names[idx] = strings.ToLower(pduToString(pdu))
			}
			return nil
		})
		if len(names) > 0 {
			conn.Walk(OIDEntPhySensorValue, func(pdu gosnmp.SnmpPDU) error {
				idx := extractIndex(pdu.Name, OIDEntPhySensorValue)
				v, ok := numericPercent(pdu)
				if !ok {
					return nil
				}
				name := names[idx]
				if !info.HasCPU && strings.Contains(name, "cpu") {
					info.CPUUsage, info.HasCPU = v, true
				}
				if !info.HasRAM && (strings.Contains(name, "mem") || strings.Contains(name, "ram")) {
					info.RAMUsage, info.HasRAM = v, true
				}
				return nil
			})
		}
	}

	// 5) HOST-RESOURCES: hrStorage с описанием RAM/Memory
	if !info.HasRAM {
		descr := make(map[int]string)
		sizes := make(map[int]uint64)
		conn.Walk(OIDHrStorageDescr, func(pdu gosnmp.SnmpPDU) error {
			if idx := extractIndex(pdu.Name, OIDHrStorageDescr); idx > 0 {
				descr[idx] = strings.ToLower(pduToString(pdu))
			}
			return nil
		})
		conn.Walk(OIDHrStorageSize, func(pdu gosnmp.SnmpPDU) error {
			if idx := extractIndex(pdu.Name, OIDHrStorageSize); idx > 0 {
				if v, ok := numericU64(pdu); ok {
					sizes[idx] = v
				}
			}
			return nil
		})
		conn.Walk(OIDHrStorageUsed, func(pdu gosnmp.SnmpPDU) error {
			idx := extractIndex(pdu.Name, OIDHrStorageUsed)
			d := descr[idx]
			if idx > 0 && sizes[idx] > 0 && (strings.Contains(d, "ram") || strings.Contains(d, "memory")) {
				if used, ok := numericU64(pdu); ok {
					info.RAMUsage = float64(used) / float64(sizes[idx]) * 100
					info.HasRAM = true
				}
			}
			return nil
		})
	}

	if !info.HasCPU && !info.HasRAM {
		c.mu.Lock()
		c.noRes[info.IP] = true
		c.mu.Unlock()
	}
}

func getUint64(pdu *gosnmp.SnmpPacket, oid string) uint64 {
	for _, v := range pdu.Variables {
		if v.Name == oid {
			return gosnmp.ToBigInt(v.Value).Uint64()
		}
	}
	return 0
}

func (c *Client) PollSwitch(ip string) (*SwitchInfo, error) {
	conn, err := c.connect(ip)
	if err != nil {
		return &SwitchInfo{IP: ip, Error: err.Error()}, err
	}
	defer conn.Conn.Close()

	info := &SwitchInfo{
		IP:       ip,
		LastPoll: time.Now(),
	}

	sysOids := []string{OIDSysDescr, OIDSysName, OIDSysObjectID, OIDIfNumber}
	result, err := conn.Get(sysOids)
	if err != nil {
		info.Error = fmt.Sprintf("GET sysinfo: %v", err)
		return info, err
	}

	info.SysDescr = getString(result, OIDSysDescr)
	info.SysName = getString(result, OIDSysName)
	info.ObjectID = getString(result, OIDSysObjectID)
	info.Model = extractModel(info.SysDescr, info.ObjectID)

	portCount := int(getUint64(result, OIDIfNumber))
	if portCount > 256 {
		portCount = 256
	}
	info.PortCount = portCount

	info.Ports, err = c.pollPorts(conn, ip, portCount)
	if err != nil {
		log.Printf("[%s] poll ports error: %v", ip, err)
	}

	info.Neighbors, err = c.pollLLDP(conn)
	if err != nil {
		log.Printf("[%s] LLDP poll error: %v", ip, err)
	}

	macData := c.pollMACTable(conn)
	c.enrichPorts(info, macData)
	info.MAC = c.pollBaseMAC(conn, info)
	c.pollResources(conn, info)
	c.calculateRates(ip, info)

	return info, nil
}

func (c *Client) pollPorts(conn *gosnmp.GoSNMP, ip string, portCount int) ([]PortStats, error) {
	ports := make(map[int]*PortStats)

	type walkDef struct {
		oid     string
		handler func(idx int, value gosnmp.SnmpPDU, port *PortStats)
	}

	walks := []walkDef{
		{OIDIfDescr, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.Description = pduToString(v)
			p.Name = p.Description
		}},
		{OIDIfSpeed, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.Speed = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfHighSpeed, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			hs := gosnmp.ToBigInt(v.Value).Uint64()
			if hs > 0 {
				p.Speed = hs * 1_000_000
			}
		}},
		{OIDIfPhysAddr, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			if v.Type == gosnmp.OctetString {
				b := v.Value.([]byte)
				if len(b) == 6 {
					p.MACAddress = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
						b[0], b[1], b[2], b[3], b[4], b[5])
				}
			}
		}},
		{OIDIfAdminStatus, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.AdminStatus = int(gosnmp.ToBigInt(v.Value).Int64())
		}},
		{OIDIfOperStatus, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.OperStatus = int(gosnmp.ToBigInt(v.Value).Int64())
		}},
		{OIDIfHCInOctets, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.InOctets = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfHCOutOctets, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.OutOctets = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfHCInUcastPkts, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.InPackets = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfHCOutUcastPkts, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.OutPackets = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfInErrors, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.InErrors = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfOutErrors, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.OutErrors = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfAlias, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.Alias = pduToString(v)
		}},
		{OIDIfInDiscards, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.InDiscards = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfOutDiscards, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.OutDiscards = gosnmp.ToBigInt(v.Value).Uint64()
		}},
		{OIDIfInUnknownProtos, func(idx int, v gosnmp.SnmpPDU, p *PortStats) {
			p.InUnknownProtos = gosnmp.ToBigInt(v.Value).Uint64()
		}},
	}

	for _, w := range walks {
		err := conn.BulkWalk(w.oid, func(pdu gosnmp.SnmpPDU) error {
			idx := extractIndex(pdu.Name, w.oid)
			if idx <= 0 || idx > portCount+10 {
				return nil
			}
			if _, ok := ports[idx]; !ok {
				ports[idx] = &PortStats{Index: idx, Timestamp: time.Now()}
			}
			w.handler(idx, pdu, ports[idx])
			return nil
		})
		if err != nil {
			if strings.Contains(w.oid, "31.1.1") {
				fallbackOID := getFallbackOID(w.oid)
				if fallbackOID != "" {
					conn.BulkWalk(fallbackOID, func(pdu gosnmp.SnmpPDU) error {
						idx := extractIndex(pdu.Name, fallbackOID)
						if idx <= 0 {
							return nil
						}
						if _, ok := ports[idx]; !ok {
							ports[idx] = &PortStats{Index: idx, Timestamp: time.Now()}
						}
						w.handler(idx, pdu, ports[idx])
						return nil
					})
				}
			}
		}
	}

	result := make([]PortStats, 0, len(ports))
	for i := 1; i <= portCount; i++ {
		if p, ok := ports[i]; ok {
			if isEthernetPort(p.Description) {
				result = append(result, *p)
			}
		}
	}

	return result, nil
}

func (c *Client) pollLLDP(conn *gosnmp.GoSNMP) ([]Neighbor, error) {
	neighbors := make(map[int]*Neighbor)

	conn.BulkWalk(OIDLldpRemSysName, func(pdu gosnmp.SnmpPDU) error {
		localPort := extractLLDPLocalPort(pdu.Name, OIDLldpRemSysName)
		if localPort <= 0 {
			return nil
		}
		if _, ok := neighbors[localPort]; !ok {
			neighbors[localPort] = &Neighbor{LocalPort: localPort}
		}
		neighbors[localPort].RemoteName = pduToString(pdu)
		return nil
	})

	conn.BulkWalk(OIDLldpRemPortId, func(pdu gosnmp.SnmpPDU) error {
		localPort := extractLLDPLocalPort(pdu.Name, OIDLldpRemPortId)
		if localPort <= 0 {
			return nil
		}
		if _, ok := neighbors[localPort]; !ok {
			neighbors[localPort] = &Neighbor{LocalPort: localPort}
		}
		neighbors[localPort].RemotePort = formatPortID(pdu) // ← было pduToString(pdu)
		return nil
	})

	conn.BulkWalk(OIDLldpRemChassisId, func(pdu gosnmp.SnmpPDU) error {
		localPort := extractLLDPLocalPort(pdu.Name, OIDLldpRemChassisId)
		if localPort <= 0 {
			return nil
		}
		if _, ok := neighbors[localPort]; !ok {
			neighbors[localPort] = &Neighbor{LocalPort: localPort}
		}
		b := pduToBytes(pdu)
		if len(b) == 6 {
			neighbors[localPort].ChassisID = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
				b[0], b[1], b[2], b[3], b[4], b[5])
		} else {
			neighbors[localPort].ChassisID = string(b)
		}
		return nil
	})

	conn.BulkWalk(OIDLldpRemManAddr, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, OIDLldpRemManAddr+".")
		parts := strings.Split(suffix, ".")
		if len(parts) < 5 {
			return nil
		}
		localPort, _ := strconv.Atoi(parts[1])
		addrSubtype, _ := strconv.Atoi(parts[3])
		addrLen, _ := strconv.Atoi(parts[4])

		if addrSubtype == 1 && addrLen == 4 && len(parts) >= 9 {
			ip := fmt.Sprintf("%s.%s.%s.%s", parts[5], parts[6], parts[7], parts[8])
			if n, ok := neighbors[localPort]; ok {
				n.RemoteIP = ip
			}
		}
		return nil
	})

	result := make([]Neighbor, 0, len(neighbors))
	for _, n := range neighbors {
		n.IsDLlink = isDlinkDevice(n.RemoteName, n.ChassisID)
		result = append(result, *n)
	}

	return result, nil
}

// pollMACTable опрашивает FDB таблицу и собирает MAC-адреса по портам
func (c *Client) pollMACTable(conn *gosnmp.GoSNMP) map[int][]string {
	result := make(map[int][]string)

	// === Способ 1: Q-Bridge MIB (самый надёжный для D-Link) ===
	// OID: .1.3.6.1.2.1.17.7.1.2.2.1.2.<VLAN>.<b1>.<b2>.<b3>.<b4>.<b5>.<b6>
	// Value = bridge port number (целое число)
	qbridgeOID := ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	qbridgeBase := qbridgeOID + "."
	qbridgeCount := 0

	conn.BulkWalk(qbridgeOID, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, qbridgeBase)
		parts := strings.Split(suffix, ".")

		// Формат: VLAN.b1.b2.b3.b4.b5.b6 = минимум 7 частей
		if len(parts) < 7 {
			return nil
		}

		// parts[0] = VLAN ID, parts[1..6] = MAC-адрес
		var macBytes []byte
		for i := 1; i <= 6 && i < len(parts); i++ {
			v, _ := strconv.Atoi(parts[i])
			macBytes = append(macBytes, byte(v))
		}

		if len(macBytes) != 6 {
			return nil
		}

		// Пропускаем multicast/broadcast
		if macBytes[0]&0x01 != 0 {
			return nil
		}

		macStr := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
			macBytes[0], macBytes[1], macBytes[2],
			macBytes[3], macBytes[4], macBytes[5])

		if macStr == "00:00:00:00:00:00" {
			return nil
		}

		bridgePort := int(gosnmp.ToBigInt(pdu.Value).Int64())
		if bridgePort > 0 {
			result[bridgePort] = append(result[bridgePort], macStr)
			qbridgeCount++
		}
		return nil
	})

	if qbridgeCount > 0 {
		log.Printf("Q-Bridge FDB: найдено %d MAC-записей", qbridgeCount)
		return c.convertBridgeToIfIndex(conn, result)
	}

	// === Способ 2: Bridge MIB с MAC в значении PDU (D-Link специфика) ===
	// dot1dTpFdbAddress: .1.3.6.1.2.1.17.4.3.1.1.<b1>.<b2>.<b3>.<b4>.<b5>.<b6>
	// Value = MAC-адрес как OctetString (6 байт)
	// dot1dTpFdbPort:    .1.3.6.1.2.1.17.4.3.1.2.<b1>.<b2>.<b3>.<b4>.<b5>.<b6>
	// Value = bridge port number (целое число)

	// Сначала собираем маппинг MAC -> bridge port из таблицы FdbPort
	macToPort := make(map[string]int)
	fdbPortOID := OIDBridgeFdbPort
	fdbPortBase := fdbPortOID + "."

	conn.BulkWalk(fdbPortOID, func(pdu gosnmp.SnmpPDU) error {
		suffix := strings.TrimPrefix(pdu.Name, fdbPortBase)
		parts := strings.Split(suffix, ".")

		var macBytes []byte
		if len(parts) >= 6 {
			startIdx := 0
			if len(parts) == 7 {
				startIdx = 1 // первый элемент может быть VLAN
			}
			for i := startIdx; i < startIdx+6 && i < len(parts); i++ {
				v, _ := strconv.Atoi(parts[i])
				macBytes = append(macBytes, byte(v))
			}
		}

		if len(macBytes) == 6 {
			macStr := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
				macBytes[0], macBytes[1], macBytes[2],
				macBytes[3], macBytes[4], macBytes[5])
			bridgePort := int(gosnmp.ToBigInt(pdu.Value).Int64())
			if bridgePort > 0 {
				macToPort[macStr] = bridgePort
			}
		}
		return nil
	})

	// Теперь обходим FdbAddress — здесь MAC может быть в значении PDU
	fdbAddrOID := OIDBridgeFdbAddress
	fdbAddrBase := fdbAddrOID + "."
	addrCount := 0

	conn.BulkWalk(fdbAddrOID, func(pdu gosnmp.SnmpPDU) error {
		var macStr string

		// Проверяем: MAC в значении PDU (OctetString, 6 байт)?
		if pdu.Type == gosnmp.OctetString {
			b, ok := pdu.Value.([]byte)
			if ok && len(b) == 6 {
				macStr = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
					b[0], b[1], b[2], b[3], b[4], b[5])
			}
		}

		// Если не нашли в значении — пробуем из OID суффикса
		if macStr == "" {
			suffix := strings.TrimPrefix(pdu.Name, fdbAddrBase)
			parts := strings.Split(suffix, ".")
			var macBytes []byte
			if len(parts) == 6 {
				for _, p := range parts {
					v, _ := strconv.Atoi(p)
					macBytes = append(macBytes, byte(v))
				}
			} else if len(parts) >= 7 {
				for i := 1; i <= 6 && i < len(parts); i++ {
					v, _ := strconv.Atoi(parts[i])
					macBytes = append(macBytes, byte(v))
				}
			}
			if len(macBytes) == 6 {
				macStr = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
					macBytes[0], macBytes[1], macBytes[2],
					macBytes[3], macBytes[4], macBytes[5])
			}
		}

		if macStr == "" || macStr == "00:00:00:00:00:00" {
			return nil
		}

		// Пропускаем multicast
		firstByte, _ := strconv.ParseUint(macStr[:2], 16, 8)
		if firstByte&0x01 != 0 {
			return nil
		}

		// Ищем bridge port из таблицы FdbPort
		if bridgePort, ok := macToPort[macStr]; ok {
			result[bridgePort] = append(result[bridgePort], macStr)
			addrCount++
		} else {
			// Если нет в FdbPort — пробуем значение как порт
			bridgePort := int(gosnmp.ToBigInt(pdu.Value).Int64())
			if bridgePort > 0 && bridgePort < 256 {
				result[bridgePort] = append(result[bridgePort], macStr)
				addrCount++
			}
		}

		return nil
	})

	log.Printf("Bridge FDB: найдено %d MAC-записей", addrCount)
	return c.convertBridgeToIfIndex(conn, result)
}

// convertBridgeToIfIndex конвертирует bridge port номера в ifIndex и убирает дубликаты
func (c *Client) convertBridgeToIfIndex(conn *gosnmp.GoSNMP, macByBridgePort map[int][]string) map[int][]string {
	bridgeToIf := make(map[int]int)
	conn.BulkWalk(OIDBridgeBasePort, func(pdu gosnmp.SnmpPDU) error {
		idx := extractIndex(pdu.Name, OIDBridgeBasePort)
		ifIdx := int(gosnmp.ToBigInt(pdu.Value).Int64())
		bridgeToIf[idx] = ifIdx
		return nil
	})

	// Если маппинг пустой — bridge port == ifIndex (как на вашем D-Link)
	if len(bridgeToIf) == 0 {
		for bp := range macByBridgePort {
			bridgeToIf[bp] = bp
		}
	}

	finalResult := make(map[int][]string)
	for bp, macs := range macByBridgePort {
		ifIdx, ok := bridgeToIf[bp]
		if !ok {
			continue
		}
		for _, m := range macs {
			lower := strings.ToLower(m)
			// Проверка дубликатов
			found := false
			for _, existing := range finalResult[ifIdx] {
				if existing == lower {
					found = true
					break
				}
			}
			if !found {
				finalResult[ifIdx] = append(finalResult[ifIdx], lower)
			}
		}
	}

	return finalResult
}

// enrichPorts добавляет информацию о соседях и MAC к портам
func (c *Client) enrichPorts(info *SwitchInfo, macData map[int][]string) {
	neighborMap := make(map[int]*Neighbor)
	for i := range info.Neighbors {
		neighborMap[info.Neighbors[i].LocalPort] = &info.Neighbors[i]
	}

	for i := range info.Ports {
		p := &info.Ports[i]

		// Список MAC-адресов за портом
		if macs, ok := macData[p.Index]; ok {
			p.MACList = macs
			p.MACCount = len(macs)
		}

		// LLDP сосед
		if n, ok := neighborMap[p.Index]; ok {
			p.NeighborName = n.RemoteName
			p.NeighborIP = n.RemoteIP
			p.NeighborPort = n.RemotePort
			p.HasRouter = n.IsDLlink
		}

		// Эвристика: много MAC без LLDP = вероятно uplink
		if !p.HasRouter && p.MACCount > 10 && p.OperStatus == 1 {
			p.HasRouter = true
			p.NeighborName = fmt.Sprintf("unknown (%d MACs)", p.MACCount)
		}

		// Формируем описание ошибок
		p.BuildErrorDetails()
	}
}

func (c *Client) calculateRates(ip string, info *SwitchInfo) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	prevTime, hasPrev := c.prevTime[ip]
	prevPorts := c.prevStats[ip]

	if hasPrev && prevPorts != nil {
		elapsed := now.Sub(prevTime).Seconds()
		if elapsed > 0 {
			for i := range info.Ports {
				p := &info.Ports[i]
				if prev, ok := prevPorts[p.Index]; ok {
					inDelta := counterDelta(p.InOctets, prev.InOctets)
					outDelta := counterDelta(p.OutOctets, prev.OutOctets)
					pktInDelta := counterDelta(p.InPackets, prev.InPackets)
					pktOutDelta := counterDelta(p.OutPackets, prev.OutPackets)

					p.InRate = float64(inDelta) / elapsed
					p.OutRate = float64(outDelta) / elapsed
					p.PacketInRate = float64(pktInDelta) / elapsed
					p.PacketOutRate = float64(pktOutDelta) / elapsed

					if p.Speed > 0 {
						maxBytesPerSec := float64(p.Speed) / 8.0
						totalRate := p.InRate + p.OutRate
						p.Utilization = (totalRate / maxBytesPerSec) * 100.0
						if p.Utilization > 100 {
							p.Utilization = 100
						}
					}

					p.IsAnomalous = p.Utilization > 70 || p.PacketInRate > 100000 || p.PacketOutRate > 100000
				}
			}
		}
	}

	newPrev := make(map[int]*PortStats)
	for i := range info.Ports {
		cp := info.Ports[i]
		newPrev[cp.Index] = &cp
	}
	c.prevStats[ip] = newPrev
	c.prevTime[ip] = now
}

func extractIndex(fullOID, baseOID string) int {
	suffix := strings.TrimPrefix(fullOID, baseOID+".")
	if suffix == fullOID {
		suffix = strings.TrimPrefix(fullOID, baseOID)
		suffix = strings.TrimPrefix(suffix, ".")
	}
	idx, _ := strconv.Atoi(suffix)
	return idx
}

func extractLLDPLocalPort(fullOID, baseOID string) int {
	suffix := strings.TrimPrefix(fullOID, baseOID+".")
	parts := strings.Split(suffix, ".")
	if len(parts) >= 2 {
		port, _ := strconv.Atoi(parts[1])
		return port
	}
	return 0
}

func pduToString(pdu gosnmp.SnmpPDU) string {
	switch pdu.Type {
	case gosnmp.OctetString:
		return string(pdu.Value.([]byte))
	default:
		return fmt.Sprintf("%v", pdu.Value)
	}
}

func pduToBytes(pdu gosnmp.SnmpPDU) []byte {
	if pdu.Type == gosnmp.OctetString {
		return pdu.Value.([]byte)
	}
	return nil
}

func isEthernetPort(descr string) bool {
	lower := strings.ToLower(descr)
	if strings.Contains(lower, "vlan") ||
		strings.Contains(lower, "loopback") ||
		strings.Contains(lower, "cpu") ||
		strings.Contains(lower, "null") {
		return false
	}
	return true
}

func isDlinkDevice(name, chassisID string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "dgs") ||
		strings.Contains(lower, "d-link") ||
		strings.Contains(lower, "des") ||
		strings.Contains(lower, "dlink")
}

func getFallbackOID(hcOID string) string {
	switch hcOID {
	case OIDIfHCInOctets:
		return OIDIfInOctets
	case OIDIfHCOutOctets:
		return OIDIfOutOctets
	case OIDIfHCInUcastPkts:
		return OIDIfInUcastPkts
	case OIDIfHCOutUcastPkts:
		return OIDIfOutUcastPkts
	}
	return ""
}

// BuildErrorDetails формирует человекочитаемый список ошибок порта
func (p *PortStats) BuildErrorDetails() {
	p.ErrorDetails = nil

	if p.InErrors > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Вх. ошибки: %d", p.InErrors))
	}
	if p.OutErrors > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Исх. ошибки: %d", p.OutErrors))
	}
	if p.InDiscards > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Вх. отброшено: %d", p.InDiscards))
	}
	if p.OutDiscards > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Исх. отброшено: %d", p.OutDiscards))
	}
	if p.InUnknownProtos > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Неизвестные протоколы: %d", p.InUnknownProtos))
	}
	if p.Collisions > 0 {
		p.ErrorDetails = append(p.ErrorDetails, fmt.Sprintf("Коллизии: %d", p.Collisions))
	}
}

// AnomalyCount возвращает количество аномальных портов
func (s *SwitchInfo) AnomalyCount() int {
	n := 0
	for _, p := range s.Ports {
		if p.IsAnomalous {
			n++
		}
	}
	return n
}

// UplinkCount возвращает количество uplink-портов
func (s *SwitchInfo) UplinkCount() int {
	n := 0
	for _, p := range s.Ports {
		if p.HasRouter && p.OperStatus == 1 {
			n++
		}
	}
	return n
}

// HasErrors есть ли ошибки на порту
func (p *PortStats) HasErrors() bool {
	return p.InErrors > 0 || p.OutErrors > 0
}
