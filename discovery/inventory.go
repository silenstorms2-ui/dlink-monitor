package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const LabelMaxLen = 15

type InventoryDevice struct {
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	SysName string `json:"sys_name"`
	Model   string `json:"model"`
	Label   string `json:"label"` // пользовательская метка, до 15 символов
}

type inventoryFile struct {
	SavedAt time.Time         `json:"saved_at"`
	Devices []InventoryDevice `json:"devices"`
}

// SetLabel обрезает метку до 15 символов (рун), сохраняет в памяти.
func (t *Topology) SetLabel(ip, label string) string {
	r := []rune(strings.TrimSpace(label))
	if len(r) > LabelMaxLen {
		r = r[:LabelMaxLen]
	}
	label = string(r)
	t.mu.Lock()
	t.Labels[ip] = label
	if sw, ok := t.AllSwitches[ip]; ok {
		sw.Label = label
	}
	d := t.KnownDevices[ip]
	d.IP = ip
	d.Label = label
	t.KnownDevices[ip] = d
	t.mu.Unlock()
	return label
}

func (t *Topology) RegisterDevice(d InventoryDevice) {
	if d.IP == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cur := t.KnownDevices[d.IP]
	cur.IP = d.IP
	if d.MAC != "" {
		cur.MAC = d.MAC
	}
	if d.SysName != "" {
		cur.SysName = d.SysName
	}
	if d.Model != "" {
		cur.Model = d.Model
	}
	if cur.Label == "" {
		cur.Label = d.Label
	}
	t.KnownDevices[d.IP] = cur
}

func readInventory(path string) (*inventoryFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f inventoryFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("битый JSON в %s: %w", path, err)
	}
	return &f, nil
}

// SaveInventory пишет devices.json рядом с бинарником сервера (атомарно, через tmp).
// Сливаем с уже сохранённым файлом, чтобы не потерять офлайн-устройства и метки.
func (t *Topology) SaveInventory(path string) (int, error) {
	t.mu.RLock()
	devices := make(map[string]InventoryDevice)
	for ip, d := range t.KnownDevices {
		devices[ip] = d
	}
	for ip, sw := range t.AllSwitches {
		d := devices[ip]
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
		devices[ip] = d
	}
	t.mu.RUnlock()

	if old, err := readInventory(path); err == nil {
		for _, d := range old.Devices {
			if _, ok := devices[d.IP]; !ok && d.IP != "" {
				devices[d.IP] = d
			}
		}
	}

	list := make([]InventoryDevice, 0, len(devices))
	for _, d := range devices {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].IP < list[j].IP })

	data, err := json.MarshalIndent(inventoryFile{SavedAt: time.Now(), Devices: list}, "", "  ")
	if err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return len(list), nil
}

// LoadInventory читает файл, восстанавливает seed-список, метки и MAC.
func (t *Topology) LoadInventory(path string) (int, error) {
	f, err := readInventory(path)
	if err != nil {
		return 0, err
	}
	t.mu.Lock()
	seeds := make([]string, 0, len(f.Devices))
	for _, d := range f.Devices {
		if d.IP == "" {
			continue
		}
		seeds = append(seeds, d.IP)
		cur := t.KnownDevices[d.IP]
		cur.IP = d.IP
		if d.MAC != "" {
			cur.MAC = d.MAC
		}
		if d.SysName != "" {
			cur.SysName = d.SysName
		}
		if d.Model != "" {
			cur.Model = d.Model
		}
		if d.Label != "" {
			cur.Label = d.Label
			t.Labels[d.IP] = d.Label
		}
		t.KnownDevices[d.IP] = cur
	}
	t.SeedIPs = seeds
	t.mu.Unlock()
	return len(seeds), nil
}
