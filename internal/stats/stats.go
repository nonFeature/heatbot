package stats

import (
	"sort"
	"sync"
)

// Row — обезличенный агрегат за один интервал.
type Row struct {
	Command string `json:"cmd"`
	Outcome string `json:"outcome"`
	Count   int64  `json:"count"`
	TotalMS int64  `json:"total_ms"`
}

type key struct {
	command string
	outcome string
}

type value struct {
	count   int64
	totalMS int64
}

// Collector держит статистику только в памяти процесса.
type Collector struct {
	mu    sync.Mutex
	items map[key]value
}

func New() *Collector {
	return &Collector{items: make(map[key]value)}
}

func (c *Collector) Observe(command, outcome string, milliseconds int64) {
	if c == nil {
		return
	}
	if milliseconds < 0 {
		milliseconds = 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = make(map[key]value)
	}
	k := key{command: command, outcome: outcome}
	v := c.items[k]
	v.count++
	v.totalMS += milliseconds
	c.items[k] = v
}

// Take возвращает накопленные строки и очищает интервал.
func (c *Collector) Take() []Row {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	rows := make([]Row, 0, len(c.items))
	for k, v := range c.items {
		rows = append(rows, Row{
			Command: k.command,
			Outcome: k.outcome,
			Count:   v.count,
			TotalMS: v.totalMS,
		})
	}
	clear(c.items)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Command != rows[j].Command {
			return rows[i].Command < rows[j].Command
		}
		return rows[i].Outcome < rows[j].Outcome
	})
	return rows
}
