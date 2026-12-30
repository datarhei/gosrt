package fec

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	MinCols = 2    // MinCols is the smallest supported row size.
	MaxCols = 1024 // MaxCols is the largest supported row size.

	MaxColumnCols = 255  // MaxColumnCols is the largest supported row size with column FEC: the column index is one byte, and 255 (-1) marks a row FEC packet.
	MaxMatrix     = 4096 // MaxMatrix is the largest supported number of packets in a matrix (cols × rows) with column FEC.
)

// Config represents the parsed FEC configuration.
type Config struct {
	Cols int
	// Rows is 1 for row FEC only, N >= 2 for row and column FEC (2D) with N rows, and -N (N >= 2) for
	// column FEC only with N rows, as in libsrt.
	Rows   int
	Layout string // "even" or "staircase" (the default, as in libsrt). It's the arrangement of the columns and has no effect with row FEC only.
	ARQ    string // ARQ is "always", "onreq" or "never". It is accepted for compatibility with libsrt, which defaults to "onreq".
}

// NumRows returns the number of rows of the matrix, the size of a column. It's 1 for row FEC only.
func (c Config) NumRows() int {
	if c.Rows < 0 {
		return -c.Rows
	}

	return c.Rows
}

// HasColumns returns whether column FEC packets are used.
func (c Config) HasColumns() bool {
	return c.NumRows() >= 2
}

// HasRows returns whether row FEC packets are used, i.e. whether it isn't column FEC only.
func (c Config) HasRows() bool {
	return c.Rows > 0
}

var knownKeys = map[string]bool{
	"cols":   true,
	"rows":   true,
	"layout": true,
	"arq":    true,
}

// parseFilter splits a filter string into its type and key/value pairs. It rejects malformed parts, unknown keys and duplicate keys.
func parseFilter(filterStr string) (string, map[string]string, error) {
	parts := strings.Split(filterStr, ",")

	filterType := strings.ToLower(strings.TrimSpace(parts[0]))
	if filterType != "fec" {
		return "", nil, fmt.Errorf("unsupported packet filter type %q", parts[0])
	}

	kv := map[string]string{}

	for _, part := range parts[1:] {
		key, val, ok := strings.Cut(part, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)

		if !ok || len(key) == 0 || len(val) == 0 {
			return "", nil, fmt.Errorf("invalid packet filter parameter %q, expecting key:value", part)
		}

		if !knownKeys[key] {
			return "", nil, fmt.Errorf("unknown packet filter parameter %q", key)
		}

		if _, ok := kv[key]; ok {
			return "", nil, fmt.Errorf("duplicate packet filter parameter %q", key)
		}

		kv[key] = val
	}

	return filterType, kv, nil
}

// ParseConfig parses a packet filter string into an FEC config.
//
// Example: "fec,cols:10", "fec,cols:10,rows:1,layout:even,arq:always", "fec,cols:10,rows:5" (2D) or
// "fec,cols:10,rows:-5" (columns only)
func ParseConfig(filterStr string) (Config, error) {
	cfg := Config{
		Cols:   0,
		Rows:   1,
		Layout: "staircase",
		ARQ:    "always",
	}

	_, kv, err := parseFilter(filterStr)
	if err != nil {
		return cfg, err
	}

	val, ok := kv["cols"]
	if !ok {
		return cfg, fmt.Errorf("cols must be specified")
	}

	cols, err := strconv.Atoi(val)
	if err != nil || cols < MinCols || cols > MaxCols {
		return cfg, fmt.Errorf("invalid cols %q, must be between %d and %d", val, MinCols, MaxCols)
	}
	cfg.Cols = cols

	if val, ok := kv["rows"]; ok {
		rows, err := strconv.Atoi(val)
		if err != nil || (rows >= -1 && rows < 1) || rows > MaxMatrix || rows < -MaxMatrix {
			return cfg, fmt.Errorf("invalid rows %q, must be >= 1 or < -1, and at most %d packets", val, MaxMatrix)
		}
		cfg.Rows = rows
	}

	if cfg.HasColumns() {
		if cfg.Cols > MaxColumnCols {
			return cfg, fmt.Errorf("invalid cols %d, must be at most %d with column FEC", cfg.Cols, MaxColumnCols)
		}

		if cfg.Cols*cfg.NumRows() > MaxMatrix {
			return cfg, fmt.Errorf("invalid matrix %dx%d, must have at most %d packets", cfg.Cols, cfg.NumRows(), MaxMatrix)
		}
	}

	if val, ok := kv["layout"]; ok {
		if val != "even" && val != "staircase" {
			return cfg, fmt.Errorf("invalid layout %q", val)
		}
		cfg.Layout = val
	}

	if val, ok := kv["arq"]; ok {
		if val != "always" && val != "onreq" && val != "never" {
			return cfg, fmt.Errorf("invalid arq %q", val)
		}
		cfg.ARQ = val
	}

	return cfg, nil
}

// CheckLocal checks a local packet filter configuration. Unlike ParseConfig, it accepts a partial one
// without cols, e.g. just "fec", as libsrt does: it's completed by the peer's configuration (see Negotiate).
// The values it has must be valid.
func CheckLocal(filterStr string) error {
	_, kv, err := parseFilter(filterStr)
	if err != nil {
		return err
	}

	if _, ok := kv["cols"]; ok {
		_, err = ParseConfig(filterStr)
	} else {
		_, err = ParseConfig(filterStr + ",cols:" + strconv.Itoa(MinCols))
	}

	return err
}

// Negotiate determines the packet filter of a connection from the local and the peer's configuration, as the
// listener does during the HSv5 handshake, the same way as libsrt:
//
// If the peer has no filter, no filter is used (the empty string is returned), even if there's a local one:
// a listener doesn't impose its filter on a caller that doesn't ask for one.
//
// If only the peer has a filter, the peer's filter is used. It must be supported by this package.
//
// If both have a filter, they are merged: parameters set on only one side are taken over. If both sides set
// the same parameter to different values, the configurations are incompatible. The merged configuration
// must be supported by this package.
func Negotiate(local, peer string) (string, error) {
	if len(peer) == 0 {
		return "", nil
	}

	if len(local) == 0 {
		if _, err := ParseConfig(peer); err != nil {
			return "", fmt.Errorf("peer: %w", err)
		}

		return peer, nil
	}

	localType, localKV, err := parseFilter(local)
	if err != nil {
		return "", fmt.Errorf("local: %w", err)
	}

	peerType, peerKV, err := parseFilter(peer)
	if err != nil {
		return "", fmt.Errorf("peer: %w", err)
	}

	if localType != peerType {
		return "", fmt.Errorf("packet filter type mismatch (local %q, peer %q)", localType, peerType)
	}

	merged := []string{localType}

	for _, key := range []string{"cols", "rows", "layout", "arq"} {
		lval, lok := localKV[key]
		pval, pok := peerKV[key]

		if lok && pok && lval != pval {
			return "", fmt.Errorf("packet filter parameter %q mismatch (local %q, peer %q)", key, lval, pval)
		}

		if lok {
			merged = append(merged, key+":"+lval)
		} else if pok {
			merged = append(merged, key+":"+pval)
		}
	}

	result := strings.Join(merged, ",")

	if _, err := ParseConfig(result); err != nil {
		return "", err
	}

	return result, nil
}
