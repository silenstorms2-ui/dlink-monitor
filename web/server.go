package web

import (
	"dlink-monitor/discovery"
	"dlink-monitor/scanner"
	"dlink-monitor/snmp"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

//go:embed templates/*
var templateFS embed.FS

type Server struct {
	Topology      *discovery.Topology
	Addr          string
	InventoryPath string
	tmpl          *template.Template

	mu       sync.Mutex
	polling  bool
	scanning bool
	saveMu   sync.Mutex
	autoRun  bool
	autoInt  int
	autoStop chan struct{}
}

func NewServer(topo *discovery.Topology, addr string) *Server {
	funcMap := template.FuncMap{
		"formatBytes": func(b float64) string {
			switch {
			case b >= 1_000_000_000:
				return fmt.Sprintf("%.2f ГБ/с", b/1_000_000_000)
			case b >= 1_000_000:
				return fmt.Sprintf("%.2f МБ/с", b/1_000_000)
			case b >= 1_000:
				return fmt.Sprintf("%.2f КБ/с", b/1_000)
			default:
				return fmt.Sprintf("%.0f Б/с", b)
			}
		},
		"formatSpeed": func(bps uint64) string {
			switch {
			case bps >= 1_000_000_000:
				return fmt.Sprintf("%.0f Гбит/с", float64(bps)/1_000_000_000)
			case bps >= 1_000_000:
				return fmt.Sprintf("%.0f Мбит/с", float64(bps)/1_000_000)
			default:
				return fmt.Sprintf("%d бит/с", bps)
			}
		},
		"utilClass": func(util float64) string {
			switch {
			case util > 70:
				return "critical"
			case util > 40:
				return "warning"
			case util > 10:
				return "normal"
			default:
				return "low"
			}
		},
		"portIcon": func(hasRouter, isAnomalous bool, util float64) string {
			if isAnomalous {
				return "🔴"
			}
			if hasRouter {
				return "🔗"
			}
			if util > 30 {
				return "🟡"
			}
			return "🟢"
		},
		"add": func(a, b int) int { return a + b },
	}
	tmpl, err := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		log.Fatalf("Ошибка парсинга шаблонов: %v", err)
	}
	s := &Server{Topology: topo, Addr: addr, tmpl: tmpl, InventoryPath: "devices.json", autoInt: 30}

	// Автозагрузка инвентаря при старте — не сканируем диапазон заново
	if n, err := topo.LoadInventory(s.InventoryPath); err == nil && n > 0 {
		log.Printf("Загружено %d устройств из %s, запускаю опрос", n, s.InventoryPath)
		go func() {
			if s.tryStartPoll() {
				topo.Refresh()
				s.finishPoll()
			}
		}()
	}
	return s
}

func (s *Server) tryStartPoll() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.polling || s.scanning {
		return false
	}
	s.polling = true
	return true
}

func (s *Server) finishPoll() {
	s.mu.Lock()
	s.polling = false
	s.mu.Unlock()
}

func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/refresh", s.handleRefresh)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/topology", s.handleTopologyJSON)
	mux.HandleFunc("/api/graph", s.handleGraphJSON)
	mux.HandleFunc("/api/switch/", s.handleSwitchDetail)
	mux.HandleFunc("/api/save", s.handleSave)
	mux.HandleFunc("/api/load", s.handleLoad)
	mux.HandleFunc("/api/label", s.handleLabel)
	mux.HandleFunc("/api/auto", s.handleAuto)
	log.Printf("Веб-сервер запущен на http://%s", s.Addr)
	return http.ListenAndServe(s.Addr, mux)
}

func jsonResp(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	seeds, community := s.Topology.Meta() // под t.mu, а не s.mu
	s.mu.Lock()
	data := map[string]interface{}{
		"Snapshot":     s.Topology.GetSnapshot(),
		"SeedIPs":      strings.Join(seeds, ", "),
		"Community":    community,
		"Polling":      s.polling,
		"Scanning":     s.scanning,
		"AutoRunning":  s.autoRun,
		"AutoInterval": s.autoInt,
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, "index.html", data); err != nil {
		log.Printf("template: %v", err)
	}
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.tryStartPoll() {
		jsonResp(w, map[string]string{"status": "busy"})
		return
	}
	go func() {
		defer s.finishPoll()
		s.Topology.Refresh()
	}()
	jsonResp(w, map[string]string{"status": "started"})
}

type ScanRequest struct {
	Targets   string `json:"targets"`
	Community string `json:"community"`
	SnmpVer   int    `json:"snmpver"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.scanning || s.polling {
		s.mu.Unlock()
		jsonResp(w, map[string]string{"status": "busy"})
		return
	}
	s.scanning = true
	s.mu.Unlock()

	go func() {
		defer func() { s.mu.Lock(); s.scanning = false; s.mu.Unlock() }()
		community := req.Community
		if community == "" {
			community = s.Topology.Community
		}
		sc := scanner.NewScanner(community)
		if req.SnmpVer == 1 {
			sc.Version = gosnmp.Version1
		}
		devices, err := sc.ScanTargets(req.Targets)
		if err != nil {
			log.Printf("Ошибка сканирования: %v", err)
			return
		}
		for _, d := range devices {
			s.Topology.RegisterDevice(discovery.InventoryDevice{
				IP: d.IP, MAC: d.MAC, SysName: d.SysName, Model: d.Model,
			})
		}
		s.Topology.SetSeedIPs(scanner.GetSeedIPs(devices))
		s.Topology.SetCommunity(community)
		s.Topology.Refresh()
		s.saveMu.Lock()
		if n, err := s.Topology.SaveInventory(s.InventoryPath); err != nil {
			log.Printf("Автосохранение инвентаря: %v", err)
		} else {
			log.Printf("Инвентарь автосохранён: %d устройств", n)
		}
		s.saveMu.Unlock()
	}()
	jsonResp(w, map[string]string{"status": "scanning_started"})
}

func (s *Server) handleSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	n, err := s.Topology.SaveInventory(s.InventoryPath)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		jsonResp(w, map[string]string{"status": "error", "error": err.Error()})
		return
	}
	jsonResp(w, map[string]interface{}{"status": "ok", "count": n, "file": s.InventoryPath})
}

func (s *Server) handleLoad(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	n, err := s.Topology.LoadInventory(s.InventoryPath)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		jsonResp(w, map[string]string{"status": "error", "error": err.Error()})
		return
	}
	if s.tryStartPoll() {
		go func() {
			defer s.finishPoll()
			s.Topology.Refresh()
		}()
	}
	jsonResp(w, map[string]interface{}{"status": "ok", "count": n})
}

func (s *Server) handleLabel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IP    string `json:"ip"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IP == "" {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	label := s.Topology.SetLabel(req.IP, req.Label)
	s.saveMu.Lock()
	if _, err := s.Topology.SaveInventory(s.InventoryPath); err != nil {
		log.Printf("Сохранение метки: %v", err)
	}
	s.saveMu.Unlock()
	jsonResp(w, map[string]string{"status": "ok", "label": label})
}

// handleAuto: GET — состояние; POST {action:"start"|"stop", interval:10|30|60}
func (s *Server) handleAuto(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		jsonResp(w, map[string]interface{}{"running": s.autoRun, "interval": s.autoInt})
		s.mu.Unlock()
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action   string `json:"action"`
		Interval int    `json:"interval"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Action {
	case "stop":
		s.stopAutoLocked()
	case "start":
		if req.Interval != 10 && req.Interval != 30 && req.Interval != 60 {
			req.Interval = 30
		}
		s.startAutoLocked(req.Interval)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	jsonResp(w, map[string]interface{}{"running": s.autoRun, "interval": s.autoInt})
}

func (s *Server) stopAutoLocked() {
	if s.autoRun {
		close(s.autoStop)
		s.autoRun = false
		s.autoStop = nil
	}
}

func (s *Server) startAutoLocked(interval int) {
	s.stopAutoLocked()
	s.autoInt = interval
	s.autoRun = true
	stop := make(chan struct{})
	s.autoStop = stop
	go func() {
		tk := time.NewTicker(time.Duration(interval) * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if !s.tryStartPoll() {
					continue
				}
				s.Topology.Refresh()
				s.finishPoll()
			}
		}
	}()
}

func (s *Server) handleTopologyJSON(w http.ResponseWriter, r *http.Request) {
	jsonResp(w, s.Topology.GetSnapshot())
}

type GraphData struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

type GraphNode struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	IP        string  `json:"ip"`
	Model     string  `json:"model"`
	MAC       string  `json:"mac"`
	Tag       string  `json:"tag"`
	Anomalies int     `json:"anomalies"`
	CPU       float64 `json:"cpu"`
	RAM       float64 `json:"ram"`
	HasCPU    bool    `json:"has_cpu"`
	HasRAM    bool    `json:"has_ram"`
}

type GraphEdge struct {
	From        string  `json:"from"`
	To          string  `json:"to"`
	FromPort    int     `json:"from_port"`
	ToPort      string  `json:"to_port"`
	NeighborIP  string  `json:"neighbor_ip"`
	Utilization float64 `json:"utilization"`
	IsAnomalous bool    `json:"is_anomalous"`
	ViaMAC      bool    `json:"via_mac"` // связь построена по FDB (MAC виден за портом), не по LLDP
}

func (s *Server) handleGraphJSON(w http.ResponseWriter, r *http.Request) {
	snap := s.Topology.GetSnapshot()
	var sws []*snmp.SwitchInfo
	s.Topology.ForEachSwitch(func(sw *snmp.SwitchInfo) { sws = append(sws, sw) })
	sort.Slice(sws, func(i, j int) bool { return sws[i].IP < sws[j].IP })

	graph := GraphData{Nodes: make([]GraphNode, 0, len(sws)), Edges: make([]GraphEdge, 0)}
	nodeSet := make(map[string]bool)
	portUtil := make(map[string]map[int]float64)
	for _, sw := range sws {
		label := sw.SysName
		if label == "" {
			label = sw.IP
		}
		graph.Nodes = append(graph.Nodes, GraphNode{
			ID: sw.IP, Label: label, IP: sw.IP, Model: sw.Model, MAC: sw.MAC, Tag: sw.Label,
			Anomalies: sw.AnomalyCount(), CPU: sw.CPUUsage, RAM: sw.RAMUsage,
			HasCPU: sw.HasCPU, HasRAM: sw.HasRAM,
		})
		nodeSet[sw.IP] = true
		portUtil[sw.IP] = make(map[int]float64)
		for _, p := range sw.Ports {
			portUtil[sw.IP][p.Index] = p.Utilization
		}
	}

	// Одна ребро на пару устройств; LLDP приоритетнее MAC, порты дополняем с обеих сторон
	edges := make(map[string]*GraphEdge)
	key := func(a, b string) string {
		if a < b {
			return a + "|" + b
		}
		return b + "|" + a
	}
	add := func(from, to string, fp int, tp string, util float64, anom, viaMAC bool) {
		if from == to || !nodeSet[from] || !nodeSet[to] {
			return
		}
		k := key(from, to)
		e, ok := edges[k]
		if !ok {
			edges[k] = &GraphEdge{From: from, To: to, FromPort: fp, ToPort: tp,
				NeighborIP: to, Utilization: util, IsAnomalous: anom, ViaMAC: viaMAC}
			return
		}
		if e.From == from {
			if e.FromPort == 0 && fp > 0 {
				e.FromPort = fp
			}
			if e.ToPort == "" && tp != "" {
				e.ToPort = tp
			}
		} else {
			if e.ToPort == "" && fp > 0 {
				e.ToPort = strconv.Itoa(fp)
			}
			if e.FromPort == 0 && tp != "" {
				if v, err := strconv.Atoi(tp); err == nil {
					e.FromPort = v
				}
			}
		}
		if !viaMAC {
			e.ViaMAC = false
		}
		if util > e.Utilization {
			e.Utilization = util
		}
		if anom {
			e.IsAnomalous = true
		}
	}

	for _, sw := range sws { // LLDP
		for _, p := range sw.Ports {
			if p.OperStatus == 1 && p.NeighborIP != "" {
				add(sw.IP, p.NeighborIP, p.Index, p.NeighborPort, p.Utilization, p.IsAnomalous, false)
			}
		}
	}
	for _, l := range snap.MACLinks { // FDB: MAC соседа виден за портом
		add(l.SwitchIP, l.NeighborIP, l.PortIndex, "", portUtil[l.SwitchIP][l.PortIndex], false, true)
	}

	keys := make([]string, 0, len(edges))
	for k := range edges {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		graph.Edges = append(graph.Edges, *edges[k])
	}
	jsonResp(w, graph)
}

func (s *Server) handleSwitchDetail(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimPrefix(r.URL.Path, "/api/switch/")
	sw, ok := s.Topology.GetSwitch(ip)
	if !ok {
		http.Error(w, "Коммутатор не найден", http.StatusNotFound)
		return
	}
	jsonResp(w, sw)
}
