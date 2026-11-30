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
	"strings"
	"sync"

	"github.com/gosnmp/gosnmp"
)

//go:embed templates/*
var templateFS embed.FS

type Server struct {
	Topology *discovery.Topology
	Addr     string
	tmpl     *template.Template
	mu       sync.Mutex
	polling  bool
	scanning bool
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

	tmpl, _ := template.New("").Funcs(funcMap).ParseFS(templateFS, "templates/*.html")

	return &Server{
		Topology: topo,
		Addr:     addr,
		tmpl:     tmpl,
	}
}

func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/refresh", s.handleRefresh)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/topology", s.handleTopologyJSON)
	mux.HandleFunc("/api/graph", s.handleGraphJSON)
	mux.HandleFunc("/api/switch/", s.handleSwitchDetail)
	log.Printf("Веб-сервер запущен на http://%s", s.Addr)
	return http.ListenAndServe(s.Addr, mux)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	snapshot := s.Topology.GetSnapshot()
	data := map[string]interface{}{
		"Snapshot":  snapshot,
		"SeedIPs":   strings.Join(s.Topology.SeedIPs, ", "),
		"Community": s.Topology.Community,
		"Polling":   s.polling,
		"Scanning":  s.scanning,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.tmpl.ExecuteTemplate(w, "index.html", data)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	if s.polling || s.scanning {
		s.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"status": "busy"})
		return
	}
	s.polling = true
	s.mu.Unlock()

	go func() {
		defer func() { s.mu.Lock(); s.polling = false; s.mu.Unlock() }()
		s.Topology.Refresh()
	}()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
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
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "busy"})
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

		// Обновляем SeedIPs в топологии
		s.Topology.SetSeedIPs(scanner.GetSeedIPs(devices))
		s.Topology.Community = community

		// Сразу запускаем опрос найденных
		s.Topology.Refresh()
	}()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]string{"status": "scanning_started"})
}

func (s *Server) handleTopologyJSON(w http.ResponseWriter, r *http.Request) {
	snapshot := s.Topology.GetSnapshot()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(snapshot)
}

// GraphData структура для визуальной карты
type GraphData struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

type GraphNode struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	IP        string `json:"ip"`
	Model     string `json:"model"`
	Anomalies int    `json:"anomalies"`
}

type GraphEdge struct {
	From        string  `json:"from"`
	To          string  `json:"to"`
	FromPort    int     `json:"from_port"`
	ToPort      string  `json:"to_port"`
	NeighborIP  string  `json:"neighbor_ip"`
	Utilization float64 `json:"utilization"`
	IsAnomalous bool    `json:"is_anomalous"`
}

func (s *Server) handleGraphJSON(w http.ResponseWriter, r *http.Request) {
	snap := s.Topology.GetSnapshot()
	graph := GraphData{
		Nodes: make([]GraphNode, 0),
		Edges: make([]GraphEdge, 0),
	}

	visited := make(map[string]bool)
	var buildGraph func(sw *snmp.SwitchInfo)
	buildGraph = func(sw *snmp.SwitchInfo) {
		if sw == nil || visited[sw.IP] {
			return
		}
		visited[sw.IP] = true

		label := sw.SysName
		if label == "" {
			label = sw.IP
		}

		graph.Nodes = append(graph.Nodes, GraphNode{
			ID:        sw.IP,
			Label:     label,
			IP:        sw.IP,
			Model:     sw.Model,
			Anomalies: sw.AnomalyCount(),
		})

		// Рёбра (связи)
		for _, p := range sw.Ports {
			if p.HasRouter && p.NeighborIP != "" && p.OperStatus == 1 {
				graph.Edges = append(graph.Edges, GraphEdge{
					From:        sw.IP,
					To:          p.NeighborIP,
					FromPort:    p.Index,
					ToPort:      p.NeighborPort,
					NeighborIP:  p.NeighborIP,
					Utilization: p.Utilization,
					IsAnomalous: p.IsAnomalous,
				})
			}
		}

		for _, child := range sw.Children {
			buildGraph(child)
		}
	}

	for _, root := range snap.Roots {
		buildGraph(root)
	}

	// Добавляем устройства, которые есть в AllSwitches но не в дереве
	s.Topology.ForEachSwitch(func(sw *snmp.SwitchInfo) {
		if !visited[sw.IP] {
			buildGraph(sw)
		}
	})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(graph)
}

func (s *Server) handleSwitchDetail(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimPrefix(r.URL.Path, "/api/switch/")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	sw, ok := s.Topology.GetSwitch(ip)
	if !ok {
		http.Error(w, "Коммутатор не найден", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(sw)
}
