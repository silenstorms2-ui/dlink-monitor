package main

import (
	"dlink-monitor/discovery"
	"dlink-monitor/web"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/gosnmp/gosnmp"
)

func main() {
	var (
		ips       = flag.String("ips", "", "IP адреса, подсеть или диапазон (опционально)")
		community = flag.String("community", "public", "SNMP community string")
		listen    = flag.String("listen", ":8080", "Адрес HTTP сервера")
		cliMode   = flag.Bool("cli", false, "CLI режим")
		maxDepth  = flag.Int("depth", 5, "Глубина обнаружения")
		snmpVer   = flag.Int("snmpver", 2, "SNMP версия: 1 или 2")
	)
	flag.Parse()

	fmt.Println("╔══════════════════════════════════════════╗")
	fmt.Println("║     Монитор сети D-Link DGS v1.2        ║")
	fmt.Println("╚══════════════════════════════════════════╝")

	var seedIPs []string
	if *ips != "" {
		parts := strings.Split(*ips, ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				seedIPs = append(seedIPs, p)
			}
		}
	}

	topo := discovery.NewTopology(*community, seedIPs)
	topo.MaxDepth = *maxDepth
	if *snmpVer == 1 {
		topo.Client.Version = gosnmp.Version1
	}

	if *cliMode && len(seedIPs) > 0 {
		log.Println("Выполняется опрос...")
		topo.Refresh()
		snapshot := topo.GetSnapshot()
		fmt.Println("\n" + discovery.FormatTree(snapshot.Roots))
		return
	}

	server := web.NewServer(topo, *listen)
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("Завершение работы...")
		os.Exit(0)
	}()

	log.Printf("Откройте браузер: http://localhost%s\n", *listen)
	log.Fatal(server.Start())
}
