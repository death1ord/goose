// Package pprof parses Go runtime/pprof protobuf profiles (CPU or memory/heap)
// without external dependencies so goose can weight static optimization and
// complexity findings by actual runtime hotness.
package pprof

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/report"
)

// Profile holds aggregated flat and cumulative sample weights indexed by file,
// function name, and source line.
type Profile struct {
	SampleUnit string
	Total      int64
	ByFunc     map[string]Weight // "relPath|shortFunc" -> weight
	ByFileLine map[string]Weight // "relPath:line" -> weight
	ByFile     map[string]Weight // "relPath" -> weight
}

// Weight stores raw flat and cumulative sample counts.
type Weight struct {
	Flat int64
	Cum  int64
}

type rawFunc struct {
	id        uint64
	nameIdx   int64
	fileIdx   int64
	startLine int64
}

type rawLine struct {
	funcID uint64
	line   int64
}

type rawLoc struct {
	id    uint64
	lines []rawLine
}

type rawSample struct {
	locIDs []uint64
	values []int64
}

type rawValueType struct {
	typeIdx int64
	unitIdx int64
}

type rawProfile struct {
	sampleTypes   []rawValueType
	samples       []rawSample
	locations     map[uint64]rawLoc
	functions     map[uint64]rawFunc
	strings       []string
	defaultSample int64
}

// Load parses a Go pprof file (gzipped or raw protobuf) and normalizes file
// paths relative to root.
func Load(path, root string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, root)
}

// Parse decodes raw or gzipped pprof protobuf bytes.
func Parse(data []byte, root string) (*Profile, error) {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("pprof gzip: %w", err)
		}
		defer gz.Close()
		unpacked, err := io.ReadAll(gz)
		if err != nil {
			return nil, fmt.Errorf("pprof gunzip: %w", err)
		}
		data = unpacked
	}
	rp, err := decodeRawProfile(data)
	if err != nil {
		return nil, err
	}
	return aggregate(rp, root), nil
}

// Merge combines multiple profiles by summing normalized percentages into a
// single lookup view (taking max flat/cum percentages across profiles).
func Merge(profiles []*Profile) *Profile {
	if len(profiles) == 0 {
		return nil
	}
	if len(profiles) == 1 {
		return profiles[0]
	}
	// Normalize each profile to basis points (0..10000) so CPU ns and alloc bytes
	// combine fairly without one unit swamping the other.
	out := &Profile{
		SampleUnit: "combined_pct_bps",
		Total:      10000,
		ByFunc:     map[string]Weight{},
		ByFileLine: map[string]Weight{},
		ByFile:     map[string]Weight{},
	}
	mergeMap := func(dst, src map[string]Weight, srcTotal int64) {
		if srcTotal <= 0 {
			return
		}
		for k, w := range src {
			flatBps := int64(math.Round(float64(w.Flat) * 10000.0 / float64(srcTotal)))
			cumBps := int64(math.Round(float64(w.Cum) * 10000.0 / float64(srcTotal)))
			cur := dst[k]
			if flatBps > cur.Flat {
				cur.Flat = flatBps
			}
			if cumBps > cur.Cum {
				cur.Cum = cumBps
			}
			dst[k] = cur
		}
	}
	for _, p := range profiles {
		if p == nil || p.Total <= 0 {
			continue
		}
		mergeMap(out.ByFunc, p.ByFunc, p.Total)
		mergeMap(out.ByFileLine, p.ByFileLine, p.Total)
		mergeMap(out.ByFile, p.ByFile, p.Total)
	}
	return out
}

// Hotness returns (flatPct, cumPct, matched) for a finding at (relPath, symbol, line).
func (p *Profile) Hotness(relPath, symbol string, line int) (float64, float64, bool) {
	if p == nil || p.Total <= 0 {
		return 0, 0, false
	}
	rel := filepath.ToSlash(relPath)
	if line > 0 {
		if w, ok := p.ByFileLine[fmt.Sprintf("%s:%d", rel, line)]; ok {
			return pctOf(w.Flat, p.Total), pctOf(w.Cum, p.Total), true
		}
	}
	if symbol != "" {
		short := shortSymbolName(symbol)
		if w, ok := p.ByFunc[rel+"|"+short]; ok {
			return pctOf(w.Flat, p.Total), pctOf(w.Cum, p.Total), true
		}
		// Never bleed another function's file-level cost onto a different named symbol.
		return 0, 0, false
	}
	if w, ok := p.ByFile[rel]; ok {
		return pctOf(w.Flat, p.Total), pctOf(w.Cum, p.Total), true
	}
	return 0, 0, false
}

// AnnotateFindings enriches findings with pprof runtime sample weights and
// escalates Warn findings in hot paths (cumPct >= hotThresholdPct) to Error.
func (p *Profile) AnnotateFindings(findings []*report.Finding, hotThresholdPct float64) {
	if p == nil || p.Total <= 0 {
		return
	}
	if hotThresholdPct <= 0 {
		hotThresholdPct = 1.0
	}
	for _, f := range findings {
		if f == nil || f.Hidden {
			continue
		}
		sym, _ := f.Extra["symbol"].(string)
		if sym == "" {
			sym, _ = f.Extra["name"].(string)
		}
		flatPct, cumPct, ok := p.Hotness(f.Path, sym, f.Line)
		if !ok || (flatPct == 0 && cumPct == 0) {
			continue
		}
		if f.Extra == nil {
			f.Extra = map[string]any{}
		}
		f.Extra["pprof_flat_pct"] = flatPct
		f.Extra["pprof_cum_pct"] = cumPct
		if cumPct >= hotThresholdPct {
			f.Extra["hot_path"] = true
			if f.Severity == config.Warn {
				f.Severity = config.Error
			}
			f.Message = fmt.Sprintf("%s [hot path: %.1f%% cum / %.1f%% flat]", f.Message, cumPct, flatPct)
			if _, hasMsg := f.Extra["message"]; hasMsg {
				f.Extra["message"] = f.Message
			}
		}
	}
}

func pctOf(v, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return math.Round(float64(v)*1000.0/float64(total)) / 10.0
}

func aggregate(rp *rawProfile, root string) *Profile {
	absRoot, _ := filepath.Abs(root)
	absRoot = filepath.ToSlash(absRoot)
	realRoot := absRoot
	if r, err := filepath.EvalSymlinks(root); err == nil && r != "" {
		realRoot = filepath.ToSlash(r)
	}

	valIdx := pickValueIndex(rp)
	unit := ""
	if valIdx >= 0 && valIdx < len(rp.sampleTypes) {
		unit = strAt(rp.strings, rp.sampleTypes[valIdx].unitIdx)
	}

	prof := &Profile{
		SampleUnit: unit,
		ByFunc:     map[string]Weight{},
		ByFileLine: map[string]Weight{},
		ByFile:     map[string]Weight{},
	}

	for _, s := range rp.samples {
		if valIdx < 0 || valIdx >= len(s.values) {
			continue
		}
		val := s.values[valIdx]
		if val <= 0 {
			continue
		}
		prof.Total += val
		seenFunc := map[string]bool{}
		seenLine := map[string]bool{}
		seenFile := map[string]bool{}
		for idx, locID := range s.locIDs {
			loc, ok := rp.locations[locID]
			if !ok {
				continue
			}
			for li, ln := range loc.lines {
				fn, ok := rp.functions[ln.funcID]
				if !ok {
					continue
				}
				fname := normalizeProfilePath(strAt(rp.strings, fn.fileIdx), absRoot, realRoot)
				if fname == "" {
					continue
				}
				shortFn := shortSymbolName(strAt(rp.strings, fn.nameIdx))
				isLeaf := idx == 0 && li == 0

				if !seenFile[fname] {
					seenFile[fname] = true
					w := prof.ByFile[fname]
					w.Cum += val
					if isLeaf {
						w.Flat += val
					}
					prof.ByFile[fname] = w
				}
				if shortFn != "" {
					fk := fname + "|" + shortFn
					if !seenFunc[fk] {
						seenFunc[fk] = true
						w := prof.ByFunc[fk]
						w.Cum += val
						if isLeaf {
							w.Flat += val
						}
						prof.ByFunc[fk] = w
					}
				}
				if ln.line > 0 {
					lk := fmt.Sprintf("%s:%d", fname, ln.line)
					if !seenLine[lk] {
						seenLine[lk] = true
						w := prof.ByFileLine[lk]
						w.Cum += val
						if isLeaf {
							w.Flat += val
						}
						prof.ByFileLine[lk] = w
					}
				}
			}
		}
	}
	return prof
}

func pickValueIndex(rp *rawProfile) int {
	if len(rp.sampleTypes) == 0 {
		return 0
	}
	for i, st := range rp.sampleTypes {
		name := strAt(rp.strings, st.typeIdx)
		if name == "cpu" || name == "alloc_space" {
			return i
		}
	}
	if rp.defaultSample >= 0 && int(rp.defaultSample) < len(rp.sampleTypes) {
		return int(rp.defaultSample)
	}
	return len(rp.sampleTypes) - 1
}

func strAt(tbl []string, idx int64) string {
	if idx < 0 || int(idx) >= len(tbl) {
		return ""
	}
	return tbl[idx]
}

func normalizeProfilePath(raw, absRoot, realRoot string) string {
	if raw == "" {
		return ""
	}
	p := filepath.ToSlash(raw)
	if absRoot != "" && strings.HasPrefix(p, absRoot+"/") {
		return strings.TrimPrefix(p, absRoot+"/")
	}
	if realRoot != "" && strings.HasPrefix(p, realRoot+"/") {
		return strings.TrimPrefix(p, realRoot+"/")
	}
	return p
}

func shortSymbolName(raw string) string {
	s := raw
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	// Strip package prefix ("pkg.Func" or "pkg.(*Type).Method" -> "Func" or "Method").
	if i := strings.LastIndex(s, "."); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// ---------------------------------------------------------------------------
// Minimal protobuf wire decoder for Google profile.proto.
// ---------------------------------------------------------------------------

func decodeRawProfile(b []byte) (*rawProfile, error) {
	rp := &rawProfile{
		locations: map[uint64]rawLoc{},
		functions: map[uint64]rawFunc{},
	}
	for len(b) > 0 {
		fieldNum, wireType, n := consumeTag(b)
		if n <= 0 {
			return nil, errors.New("pprof: invalid protobuf tag")
		}
		b = b[n:]
		switch {
		case fieldNum == 1 && wireType == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			vt, err := decodeValueType(sub)
			if err != nil {
				return nil, err
			}
			rp.sampleTypes = append(rp.sampleTypes, vt)
			b = rest
		case fieldNum == 2 && wireType == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			s, err := decodeSample(sub)
			if err != nil {
				return nil, err
			}
			rp.samples = append(rp.samples, s)
			b = rest
		case fieldNum == 4 && wireType == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			loc, err := decodeLocation(sub)
			if err != nil {
				return nil, err
			}
			rp.locations[loc.id] = loc
			b = rest
		case fieldNum == 5 && wireType == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			fn, err := decodeFunction(sub)
			if err != nil {
				return nil, err
			}
			rp.functions[fn.id] = fn
			b = rest
		case fieldNum == 6 && wireType == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			rp.strings = append(rp.strings, string(sub))
			b = rest
		case fieldNum == 14 && wireType == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return nil, errors.New("pprof: invalid varint")
			}
			rp.defaultSample = int64(v)
			b = b[m:]
		default:
			rest, err := skipField(b, wireType)
			if err != nil {
				return nil, err
			}
			b = rest
		}
	}
	return rp, nil
}

func decodeValueType(b []byte) (rawValueType, error) {
	var vt rawValueType
	for len(b) > 0 {
		fn, wt, n := consumeTag(b)
		if n <= 0 {
			return vt, errors.New("pprof: bad ValueType tag")
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return vt, errors.New("pprof: bad varint")
			}
			vt.typeIdx = int64(v)
			b = b[m:]
		case fn == 2 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return vt, errors.New("pprof: bad varint")
			}
			vt.unitIdx = int64(v)
			b = b[m:]
		default:
			rest, err := skipField(b, wt)
			if err != nil {
				return vt, err
			}
			b = rest
		}
	}
	return vt, nil
}

func decodeSample(b []byte) (rawSample, error) {
	var s rawSample
	for len(b) > 0 {
		fn, wt, n := consumeTag(b)
		if n <= 0 {
			return s, errors.New("pprof: bad Sample tag")
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return s, errors.New("pprof: bad varint")
			}
			s.locIDs = append(s.locIDs, v)
			b = b[m:]
		case fn == 1 && wt == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return s, err
			}
			for len(sub) > 0 {
				v, m := binary.Uvarint(sub)
				if m <= 0 {
					return s, errors.New("pprof: bad packed locID")
				}
				s.locIDs = append(s.locIDs, v)
				sub = sub[m:]
			}
			b = rest
		case fn == 2 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return s, errors.New("pprof: bad varint")
			}
			s.values = append(s.values, int64(v))
			b = b[m:]
		case fn == 2 && wt == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return s, err
			}
			for len(sub) > 0 {
				v, m := binary.Uvarint(sub)
				if m <= 0 {
					return s, errors.New("pprof: bad packed value")
				}
				s.values = append(s.values, int64(v))
				sub = sub[m:]
			}
			b = rest
		default:
			rest, err := skipField(b, wt)
			if err != nil {
				return s, err
			}
			b = rest
		}
	}
	return s, nil
}

func decodeLocation(b []byte) (rawLoc, error) {
	var loc rawLoc
	for len(b) > 0 {
		fn, wt, n := consumeTag(b)
		if n <= 0 {
			return loc, errors.New("pprof: bad Location tag")
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return loc, errors.New("pprof: bad varint")
			}
			loc.id = v
			b = b[m:]
		case fn == 4 && wt == 2:
			sub, rest, err := consumeBytes(b)
			if err != nil {
				return loc, err
			}
			ln, err := decodeLine(sub)
			if err != nil {
				return loc, err
			}
			loc.lines = append(loc.lines, ln)
			b = rest
		default:
			rest, err := skipField(b, wt)
			if err != nil {
				return loc, err
			}
			b = rest
		}
	}
	return loc, nil
}

func decodeLine(b []byte) (rawLine, error) {
	var ln rawLine
	for len(b) > 0 {
		fn, wt, n := consumeTag(b)
		if n <= 0 {
			return ln, errors.New("pprof: bad Line tag")
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return ln, errors.New("pprof: bad varint")
			}
			ln.funcID = v
			b = b[m:]
		case fn == 2 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return ln, errors.New("pprof: bad varint")
			}
			ln.line = int64(v)
			b = b[m:]
		default:
			rest, err := skipField(b, wt)
			if err != nil {
				return ln, err
			}
			b = rest
		}
	}
	return ln, nil
}

func decodeFunction(b []byte) (rawFunc, error) {
	var f rawFunc
	for len(b) > 0 {
		fn, wt, n := consumeTag(b)
		if n <= 0 {
			return f, errors.New("pprof: bad Function tag")
		}
		b = b[n:]
		switch {
		case fn == 1 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return f, errors.New("pprof: bad varint")
			}
			f.id = v
			b = b[m:]
		case fn == 2 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return f, errors.New("pprof: bad varint")
			}
			f.nameIdx = int64(v)
			b = b[m:]
		case fn == 4 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return f, errors.New("pprof: bad varint")
			}
			f.fileIdx = int64(v)
			b = b[m:]
		case fn == 5 && wt == 0:
			v, m := binary.Uvarint(b)
			if m <= 0 {
				return f, errors.New("pprof: bad varint")
			}
			f.startLine = int64(v)
			b = b[m:]
		default:
			rest, err := skipField(b, wt)
			if err != nil {
				return f, err
			}
			b = rest
		}
	}
	return f, nil
}

func consumeTag(b []byte) (fieldNum uint64, wireType uint64, n int) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, 0, n
	}
	return v >> 3, v & 0x7, n
}

func consumeBytes(b []byte) ([]byte, []byte, error) {
	l, n := binary.Uvarint(b)
	if n <= 0 || l > uint64(len(b)-n) {
		return nil, nil, errors.New("pprof: truncated length-delimited field")
	}
	end := uint64(n) + l
	return b[n:end], b[end:], nil
}

func skipField(b []byte, wt uint64) ([]byte, error) {
	switch wt {
	case 0:
		_, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errors.New("pprof: bad varint")
		}
		return b[n:], nil
	case 1:
		if len(b) < 8 {
			return nil, errors.New("pprof: truncated fixed64")
		}
		return b[8:], nil
	case 2:
		_, rest, err := consumeBytes(b)
		return rest, err
	case 5:
		if len(b) < 4 {
			return nil, errors.New("pprof: truncated fixed32")
		}
		return b[4:], nil
	default:
		return nil, fmt.Errorf("pprof: unsupported wire type %d", wt)
	}
}
