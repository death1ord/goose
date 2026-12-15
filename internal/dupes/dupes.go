// Package dupes finds copy-pasted code blocks. Each Go file is tokenized with
// go/scanner, tokens are normalized per detection mode, and maximal repeated
// token sequences are detected with a suffix array plus LCP runs over the
// concatenated stream. The output contract matches fallow dupes: clone groups
// with stable fingerprints, clone families, duplication stats, thresholds,
// reviewed-clone keys, and baselines.
package dupes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/death1ord/goose/internal/config"
	"github.com/death1ord/goose/internal/facts"
	"github.com/death1ord/goose/internal/report"
)

// Mode is the normalization level, from strictest to loosest.
type Mode string

// Detection modes.
const (
	ModeStrict   Mode = "strict"
	ModeMild     Mode = "mild"
	ModeWeak     Mode = "weak"
	ModeSemantic Mode = "semantic"
)

// Options control one duplication run.
type Options struct {
	Mode           Mode
	MinTokens      int
	MinLines       int
	MinOccurrences int
	SkipLocal      bool
	IgnoreImports  bool
	// Fragments keeps verbatim source text on JSON instances.
	Fragments bool
	// ChangedSince holds repo-relative changed paths. When non-nil, only
	// groups with a changed instance stay in scope.
	ChangedSince map[string]bool
	// PathScope keeps groups with at least one instance under this file or
	// directory.
	PathScope string
	// IgnoredClones holds reviewed "<fingerprint>:<count>" keys from
	// duplicates.ignoredClones.
	IgnoredClones map[string]bool
	// Ignore reports whether a file is excluded from duplication analysis.
	Ignore func(rel string) bool
}

// DefaultOptions matches the documented duplicates defaults.
func DefaultOptions() Options {
	return Options{
		Mode: ModeMild, MinTokens: 50, MinLines: 5, MinOccurrences: 2,
		IgnoreImports: true, Fragments: true,
	}
}

// FromConfig maps the duplicates section of a resolved config to options.
func FromConfig(cfg *config.Config) Options {
	o := DefaultOptions()
	d := cfg.Duplicates
	switch d.Mode {
	case "strict":
		o.Mode = ModeStrict
	case "weak":
		o.Mode = ModeWeak
	case "semantic":
		o.Mode = ModeSemantic
	}
	if d.MinTokens >= 8 {
		o.MinTokens = d.MinTokens
	}
	if d.MinLines > 1 {
		o.MinLines = d.MinLines
	}
	if d.MinOccurrences >= 2 {
		o.MinOccurrences = d.MinOccurrences
	}
	o.SkipLocal = d.SkipLocal
	if d.IgnoreImports != nil {
		o.IgnoreImports = *d.IgnoreImports
	}
	o.IgnoredClones = map[string]bool{}
	for _, k := range d.IgnoredClones {
		o.IgnoredClones[k] = true
	}
	return o
}

// Instance is one occurrence of a clone.
type Instance struct {
	Path      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	StartCol  int    `json:"start_col"`
	EndCol    int    `json:"end_col"`
	Fragment  string `json:"fragment,omitempty"`
}

// Group is one maximal repeated token sequence across several places.
type Group struct {
	Fingerprint string     `json:"fingerprint"`
	Tokens      int        `json:"tokens"`
	Lines       int        `json:"lines"`
	Score       float64    `json:"score"`
	Spread      int        `json:"spread"`
	Instances   []Instance `json:"instances"`
}

// Family counts groups that share one fingerprint.
type Family struct {
	Fingerprint string `json:"fingerprint"`
	Tokens      int    `json:"tokens"`
	Groups      int    `json:"groups"`
}

// Stats summarizes the corpus the run measured.
type Stats struct {
	FilesAnalyzed         int     `json:"files_analyzed"`
	AnalyzedLines         int     `json:"analyzed_lines"`
	DuplicatedLines       int     `json:"duplicated_lines"`
	FilesWithDuplication  int     `json:"files_with_duplication"`
	CloneGroups           int     `json:"clone_groups"`
	CloneFamilies         int     `json:"clone_families"`
	DuplicationPercentage float64 `json:"duplication_percentage"`
}

// MirroredDirs names two directories that share most of their file names.
type MirroredDirs struct {
	DirA        string   `json:"dir_a"`
	DirB        string   `json:"dir_b"`
	SharedFiles []string `json:"shared_files"`
	TotalLines  int      `json:"total_lines"`
}

// Result bundles one duplication pass.
type Result struct {
	Groups             []Group
	Families           []Family
	Stats              Stats
	MirroredDirs       []MirroredDirs
	CloneGroupsIgnored int
}

// tok is one normalized token with byte and line coordinates.
type tok struct {
	norm      uint64
	file      int32
	line      int32
	col       int32
	byteStart int32
	byteEnd   int32
}

// fileData is one analyzed file.
type fileData struct {
	rel   string
	src   string
	lines int
}

type index struct {
	files []fileData
	p     []tok
	total int
}

// Detect runs the full duplication pipeline over the project.
func Detect(proj *facts.Project, opts Options) *Result {
	idx := buildIndex(proj, opts)
	res := &Result{}
	if idx != nil {
		for _, g := range detectGroups(idx, opts) {
			key := fmt.Sprintf("%s:%d", g.Fingerprint, len(g.Instances))
			if opts.IgnoredClones != nil && opts.IgnoredClones[key] {
				res.CloneGroupsIgnored++
				continue
			}
			if opts.PathScope != "" && !hasScope(g.Instances, opts.PathScope) {
				continue
			}
			if opts.ChangedSince != nil && !hasAnyChanged(g.Instances, opts.ChangedSince) {
				continue
			}
			res.Groups = append(res.Groups, g)
		}
	}
	rankGroups(res.Groups)
	res.Families = buildFamilies(res.Groups)
	res.MirroredDirs = findMirrors(res.Groups)
	res.Stats = computeStats(idx, res.Groups)
	res.Stats.CloneGroups = len(res.Groups)
	res.Stats.CloneFamilies = len(res.Families)
	return res
}

// ---------------------------------------------------------------------------
// Token stream.
// ---------------------------------------------------------------------------

func buildIndex(proj *facts.Project, opts Options) *index {
	files := sortedFiles(proj)
	totalBytes := 0
	var active []*facts.FileFacts
	for _, ff := range files {
		if ff.Generated || (opts.Ignore != nil && opts.Ignore(ff.Rel)) || strings.TrimSpace(ff.Src) == "" {
			continue
		}
		active = append(active, ff)
		totalBytes += len(ff.Src)
	}
	if len(active) == 0 {
		return nil
	}
	idx := &index{
		files: make([]fileData, 0, len(active)),
		// Roughly 1 token per ~4.5 bytes of Go source; avoids repeated slice doublings.
		p: make([]tok, 0, totalBytes/4+len(active)*2),
	}
	for _, ff := range active {
		fi := int32(len(idx.files))
		idx.files = append(idx.files, fileData{rel: ff.Rel, src: ff.Src, lines: ff.Loc})
		idx.p = appendFileTokens(idx.p, fi, ff, opts)
		// The sentinel blocks clones from crossing a file boundary.
		idx.p = append(idx.p, tok{})
		idx.total += ff.Loc
	}
	if len(idx.p) == 0 {
		return nil
	}
	return idx
}

// appendFileTokens streams one file's normalized tokens directly onto dst
// using 1-token lookahead (avoiding per-file raw/token intermediate slices).
// Each token's end byte is the start offset of the next scanned token (or EOF).
func appendFileTokens(dst []tok, fi int32, ff *facts.FileFacts, opts Options) []tok {
	skip := importSkips(ff, opts.IgnoreImports)
	srcBytes := []byte(ff.Src)
	var sc scanner.Scanner
	fset := token.NewFileSet()
	f := fset.AddFile("f", -1, len(srcBytes))
	f.SetLinesForContent(srcBytes)
	sc.Init(f, srcBytes, nil, scanner.ScanComments)

	pos, kind, lit := sc.Scan()
	if kind == token.EOF {
		return dst
	}
	// A sentinel between top-level declarations keeps a clone inside one
	// declaration: a semicolon outside every bracket ends a declaration.
	depth, boundary := 0, false
	for kind != token.EOF {
		nextPos, nextKind, nextLit := sc.Scan()
		switch kind {
		case token.LPAREN, token.LBRACK, token.LBRACE:
			depth++
		case token.RPAREN, token.RBRACK, token.RBRACE:
			if depth > 0 {
				depth--
			}
		}
		if kind != token.COMMENT && kind != token.ILLEGAL {
			p := f.Position(pos)
			if !inLines(p.Line, skip) {
				norm := normalize(kind, lit, opts.Mode)
				if norm != 0 && norm != 1 {
					end := f.Offset(nextPos)
					if boundary {
						dst = append(dst, tok{})
					}
					boundary = kind == token.SEMICOLON && depth == 0
					dst = append(dst, tok{
						norm:      norm,
						file:      fi,
						line:      int32(p.Line),
						col:       int32(p.Column - 1),
						byteStart: int32(p.Offset),
						byteEnd:   int32(end),
					})
				}
			}
		}
		pos, kind, lit = nextPos, nextKind, nextLit
	}
	return dst
}

// normalize maps a token to a mode-dependent id. Id 1 is reserved so no real
// token collides with the sentinel zero.
func normalize(t token.Token, lit string, mode Mode) uint64 {
	switch t {
	case token.IDENT:
		if mode == ModeStrict {
			return fhash("ID:" + lit)
		}
		return fhash("ID:_")
	case token.INT, token.FLOAT, token.IMAG, token.CHAR, token.STRING:
		if mode == ModeStrict || mode == ModeMild {
			return fhash("L:" + t.String() + ":" + lit)
		}
		if mode == ModeWeak {
			switch t {
			case token.STRING, token.CHAR:
				return fhash("L:STR")
			default:
				return fhash("L:NUM")
			}
		}
		return fhash("lit")
	}
	return fhash(t.String())
}

func fhash(s string) uint64 {
	var h uint64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	if h <= 1 {
		h += 2
	}
	return h
}

// ---------------------------------------------------------------------------
// Suffix array and LCP.
// ---------------------------------------------------------------------------

// detectGroups scans LCP runs whose common length stays above MinTokens. A
// greedy claim pass keeps only maximal repeats: a candidate is accepted when
// at least MinOccurrences of its suffixes reach past everything claimed, and
// then it claims its windows.
func detectGroups(idx *index, opts Options) []Group {
	p := idx.p
	n := len(p)
	if n < 2*opts.MinTokens+2 {
		return nil
	}
	sa := suffixArray(p)
	lcp := kasaiLCP(p, sa)
	L := int32(opts.MinTokens)

	type candidate struct {
		positions []int
		length    int
	}
	var cands []candidate
	i := 1
	for i < n {
		if lcp[i] < L {
			i++
			continue
		}
		start := i - 1
		j := i
		minCommon := lcp[i]
		for j < n && lcp[j] >= L {
			if lcp[j] < minCommon {
				minCommon = lcp[j]
			}
			j++
		}
		end := j
		if end > n {
			end = n
		}
		positions := make([]int, 0, end-start)
		for _, p0 := range sa[start:end] {
			if isSentinel(&p[p0]) {
				continue
			}
			positions = append(positions, int(p0))
		}
		if trimmed := idx.trim(positions, int(minCommon)); len(positions) >= opts.MinOccurrences && trimmed >= opts.MinTokens {
			cands = append(cands, candidate{positions: positions, length: trimmed})
		}
		i = j
	}
	sa = nil
	lcp = nil
	// Longest (and widest) candidates claim first so shorter sub-clones are
	// swallowed. A shorter run is still kept when its anchor is free.
	sort.SliceStable(cands, func(a, b int) bool {
		ca := cands[a].length * len(cands[a].positions)
		cb := cands[b].length * len(cands[b].positions)
		if ca != cb {
			return ca > cb
		}
		return cands[a].length > cands[b].length
	})

	claimedLen := make([]int32, n)
	covered := func(pos, length int) bool {
		return claimedLen[pos] >= int32(length)
	}
	markClaimed := func(positions []int, length int) {
		l32 := int32(length)
		for _, p0 := range positions {
			end := p0 + length
			if end > n {
				end = n
			}
			for k := p0; k < end; k++ {
				if l32 > claimedLen[k] {
					claimedLen[k] = l32
				}
			}
		}
	}

	var groups []Group
	seenFP := map[string]bool{}
	for _, cd := range cands {
		var alive []int
		for _, p0 := range cd.positions {
			if p0 >= n || isSentinel(&p[p0]) {
				continue
			}
			if covered(p0, cd.length) {
				continue
			}
			alive = append(alive, p0)
		}
		if len(alive) < opts.MinOccurrences {
			continue
		}
		instances := idx.instances(alive, cd.length, opts)
		if len(instances) < opts.MinOccurrences {
			continue
		}
		if opts.SkipLocal {
			distinct := map[string]bool{}
			for _, in := range instances {
				distinct[in.Path] = true
			}
			if len(distinct) < 2 {
				continue
			}
		}
		lines := 0
		for _, in := range instances {
			if n2 := in.EndLine - in.StartLine + 1; n2 > lines {
				lines = n2
			}
		}
		if lines < opts.MinLines {
			continue
		}
		fp := idx.fingerprint(alive[0], cd.length)
		if seenFP[fp] {
			markClaimed(alive, cd.length)
			continue
		}
		seenFP[fp] = true
		markClaimed(alive, cd.length)
		groups = append(groups, Group{
			Fingerprint: fp, Tokens: cd.length, Lines: lines, Instances: instances,
		})
	}
	return dropSubsumed(groups)
}

// dropSubsumed removes a group when each of its instances lies inside the
// matching instance of a larger group with the same members.
func dropSubsumed(groups []Group) []Group {
	var kept []Group
	for _, g := range groups {
		subsumed := false
		for _, h := range groups {
			if subsumes(h, g) {
				subsumed = true
				break
			}
		}
		if !subsumed {
			kept = append(kept, g)
		}
	}
	return kept
}

// subsumes compares instances by index: both lists are sorted by path and
// start line, and a group's instances never overlap.
func subsumes(h, g Group) bool {
	if h.Tokens <= g.Tokens || len(h.Instances) != len(g.Instances) {
		return false
	}
	for i, in := range g.Instances {
		out := h.Instances[i]
		if out.Path != in.Path || out.StartLine > in.StartLine || in.EndLine > out.EndLine {
			return false
		}
	}
	return true
}

// trim shortens length until every suffix stops at a sentinel first.
func (idx *index) trim(positions []int, length int) int {
	minRun := length
	for _, p0 := range positions {
		run := 0
		for run < length && p0+run < len(idx.p) && !isSentinel(&idx.p[p0+run]) {
			run++
		}
		if run < minRun {
			minRun = run
		}
	}
	return minRun
}

func isSentinel(t *tok) bool { return t.norm == 0 }

// instances maps suffix positions to source instances, merging overlapping
// starts within one file.
func (idx *index) instances(positions []int, length int, opts Options) []Instance {
	var out []Instance
	for _, p0 := range positions {
		start := idx.p[p0]
		if isSentinel(&start) {
			continue
		}
		fd := idx.files[start.file]
		lastTok := endTokTill(idx, p0, length)
		in := Instance{
			Path: fd.rel, StartLine: int(start.line),
			EndLine: int(lastTok.line), StartCol: int(start.col),
		}
		in.EndCol = lineEndCol(fd.src, int(lastTok.line))
		if opts.Fragments {
			in.Fragment = strings.TrimRight(fd.src[start.byteStart:lastTok.byteEnd], " \t\n")
		}
		out = append(out, in)
	}
	// Merge instances in the same file whose spans overlap.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].StartLine < out[j].StartLine
	})
	merged := out[:0]
	var last *Instance
	for i := range out {
		in := out[i]
		if last != nil && in.Path == last.Path && in.StartLine <= last.EndLine {
			continue
		}
		merged = append(merged, in)
		last = &merged[len(merged)-1]
	}
	return merged
}

// endTokTill returns the last real token within [p0, p0+length) stopping at a
// sentinel.
func endTokTill(idx *index, p0, length int) tok {
	last := idx.p[p0]
	for k := 0; k < length && p0+k < len(idx.p); k++ {
		if isSentinel(&idx.p[p0+k]) {
			break
		}
		last = idx.p[p0+k]
	}
	return last
}

// fingerprint is a content hash of the normalized window: dup:<8hex>, stable
// while the tokens stay the same.
func (idx *index) fingerprint(p0, length int) string {
	h := sha256.New()
	for k := 0; k < length; k++ {
		if p0+k >= len(idx.p) || isSentinel(&idx.p[p0+k]) {
			break
		}
		fmt.Fprintf(h, "%016x\n", idx.p[p0+k].norm)
	}
	return "dup:" + hex.EncodeToString(h.Sum(nil)[:4])
}

// suffixArray builds a suffix array in O(N log N) by radix/counting-sort
// prefix doubling over a coordinate-compressed token alphabet using int32
// indices to halve working-set memory on large repositories.
func suffixArray(s []tok) []int32 {
	n := len(s)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return []int32{0}
	}
	// Compress token hashes to small integer ranks in [0, maxRank].
	order := make([]int32, n)
	for i := range s {
		order[i] = int32(i)
	}
	sort.Slice(order, func(i, j int) bool { return s[order[i]].norm < s[order[j]].norm })
	rank := make([]int32, n)
	maxRank := int32(-1)
	var prev uint64
	for idx, oi := range order {
		v := s[oi].norm
		if idx == 0 || v != prev {
			maxRank++
			prev = v
		}
		rank[oi] = maxRank
	}
	sa := order
	bySecond := make([]int32, n)
	tmp := make([]int32, n)
	cnt := make([]int32, n)
	n32 := int32(n)

	for k := int32(1); k < n32 && maxRank < n32-1; k *= 2 {
		// 1. Order suffixes by second key rank[pos+k] (-1 for pos >= n-k).
		p := 0
		for i := n32 - k; i < n32; i++ {
			bySecond[p] = i
			p++
		}
		for i := 0; i < n; i++ {
			if sa[i] >= k {
				bySecond[p] = sa[i] - k
				p++
			}
		}
		// 2. Stable counting sort by first key rank[pos].
		classes := int(maxRank) + 1
		for i := 0; i < classes; i++ {
			cnt[i] = 0
		}
		for i := 0; i < n; i++ {
			cnt[rank[bySecond[i]]]++
		}
		for i := 1; i < classes; i++ {
			cnt[i] += cnt[i-1]
		}
		for i := n - 1; i >= 0; i-- {
			pos := bySecond[i]
			rk := rank[pos]
			cnt[rk]--
			sa[cnt[rk]] = pos
		}
		// 3. Recompute equivalence-class ranks.
		tmp[sa[0]] = 0
		newClasses := int32(1)
		for i := 1; i < n; i++ {
			if rankPair(rank, sa[i-1], sa[i], k, n32) < 0 {
				newClasses++
			}
			tmp[sa[i]] = newClasses - 1
		}
		copy(rank, tmp)
		maxRank = newClasses - 1
	}
	return sa
}

func rankPair(rank []int32, a, b, k, n int32) int {
	if rank[a] != rank[b] {
		if rank[a] < rank[b] {
			return -1
		}
		return 1
	}
	ra, rb := int32(-1), int32(-1)
	if a+k < n {
		ra = rank[a+k]
	}
	if b+k < n {
		rb = rank[b+k]
	}
	switch {
	case ra < rb:
		return -1
	case ra > rb:
		return 1
	}
	return 0
}

func kasaiLCP(s []tok, sa []int32) []int32 {
	n := len(s)
	rank := make([]int32, n)
	lcp := make([]int32, n)
	for i, p := range sa {
		rank[p] = int32(i)
	}
	h := 0
	for i := 0; i < n; i++ {
		if rank[i] == 0 {
			continue
		}
		j := int(sa[rank[i]-1])
		for i+h < n && j+h < n && s[i+h].norm == s[j+h].norm {
			h++
		}
		lcp[rank[i]] = int32(h)
		if h > 0 {
			h--
		}
	}
	return lcp
}

// ---------------------------------------------------------------------------
// Ranking, families, mirrors, stats, filters.
// ---------------------------------------------------------------------------

func rankGroups(groups []Group) {
	for i := range groups {
		g := &groups[i]
		g.Spread = groupSpread(*g)
		boost := 1 + clampF(0.15*float64(g.Spread)/8.0, 0, 0.15)
		g.Score = float64(g.Tokens*len(g.Instances)) * boost
	}
	sort.SliceStable(groups, func(i, j int) bool {
		if groups[i].Score != groups[j].Score {
			return groups[i].Score > groups[j].Score
		}
		if groups[i].Lines != groups[j].Lines {
			return groups[i].Lines > groups[j].Lines
		}
		if groups[i].Instances[0].Path != groups[j].Instances[0].Path {
			return groups[i].Instances[0].Path < groups[j].Instances[0].Path
		}
		return groups[i].Instances[0].StartLine < groups[j].Instances[0].StartLine
	})
}

func groupSpread(g Group) int {
	best := 0
	type lineSpan struct{ min, max int }
	byFile := make(map[string]lineSpan, len(g.Instances))
	seenDir := make(map[string]bool)
	var dirs [][]string
	for _, in := range g.Instances {
		if sp, ok := byFile[in.Path]; !ok {
			byFile[in.Path] = lineSpan{min: in.StartLine, max: in.StartLine}
		} else {
			if in.StartLine < sp.min {
				sp.min = in.StartLine
			}
			if in.StartLine > sp.max {
				sp.max = in.StartLine
			}
			byFile[in.Path] = sp
		}
		dir := path.Dir(in.Path)
		if !seenDir[dir] {
			seenDir[dir] = true
			dirs = append(dirs, strings.Split(dir, "/"))
		}
	}
	for _, sp := range byFile {
		if diff := sp.max - sp.min; diff > 0 {
			if d := 1 + diff/250; d > best {
				best = d
			}
		}
	}
	for i := 0; i < len(dirs); i++ {
		for j := i + 1; j < len(dirs); j++ {
			if d := dirPartsDistance(dirs[i], dirs[j]); d > best {
				best = d
			}
		}
	}
	return best
}

func dirPartsDistance(as, bs []string) int {
	i := 0
	for i < len(as) && i < len(bs) && as[i] == bs[i] {
		i++
	}
	return (len(as) - i) + (len(bs) - i)
}

func hasScope(instances []Instance, scope string) bool {
	scope = strings.TrimSuffix(scope, "/")
	for _, in := range instances {
		if in.Path == scope || strings.HasPrefix(in.Path, scope+"/") {
			return true
		}
	}
	return false
}

func hasAnyChanged(instances []Instance, changed map[string]bool) bool {
	for _, in := range instances {
		if changed[in.Path] {
			return true
		}
	}
	return false
}

func buildFamilies(groups []Group) []Family {
	byFP := map[string]*Family{}
	var order []string
	for _, g := range groups {
		f, ok := byFP[g.Fingerprint]
		if !ok {
			f = &Family{Fingerprint: g.Fingerprint, Tokens: g.Tokens}
			byFP[g.Fingerprint] = f
			order = append(order, g.Fingerprint)
		}
		f.Groups++
	}
	out := make([]Family, 0, len(order))
	for _, fp := range order {
		out = append(out, *byFP[fp])
	}
	return out
}

func computeStats(idx *index, groups []Group) Stats {
	st := Stats{}
	if idx != nil {
		st.FilesAnalyzed = len(idx.files)
		st.AnalyzedLines = idx.total
	}
	dupLinesByFile := map[string]map[int]bool{}
	involved := map[string]bool{}
	for _, g := range groups {
		for _, in := range g.Instances {
			involved[in.Path] = true
			linesMap := dupLinesByFile[in.Path]
			if linesMap == nil {
				linesMap = map[int]bool{}
				dupLinesByFile[in.Path] = linesMap
			}
			for line := in.StartLine; line <= in.EndLine; line++ {
				linesMap[line] = true
			}
		}
	}
	duped := 0
	for _, linesMap := range dupLinesByFile {
		duped += len(linesMap)
	}
	if st.AnalyzedLines > 0 && duped > st.AnalyzedLines {
		duped = st.AnalyzedLines
	}
	st.DuplicatedLines = duped
	st.FilesWithDuplication = len(involved)
	if st.AnalyzedLines > 0 {
		st.DuplicationPercentage = round2(100 * float64(duped) / float64(st.AnalyzedLines))
	}
	return st
}

func findMirrors(groups []Group) []MirroredDirs {
	type pair struct{ a, b string }
	counts := map[pair]map[string]int{}
	lines := map[pair]int{}
	for _, g := range groups {
		// Group instances by basename and count per directory so only
		// matching basenames pair up (O(K) path splits instead of O(K^2)).
		byBase := map[string]map[string]int{}
		for _, in := range g.Instances {
			base := path.Base(in.Path)
			dir := path.Dir(in.Path)
			dm := byBase[base]
			if dm == nil {
				dm = map[string]int{}
				byBase[base] = dm
			}
			dm[dir]++
		}
		for base, dm := range byBase {
			if len(dm) < 2 {
				continue
			}
			dirs := make([]string, 0, len(dm))
			for d := range dm {
				dirs = append(dirs, d)
			}
			sort.Strings(dirs)
			for i := 0; i < len(dirs); i++ {
				da := dirs[i]
				ca := dm[da]
				for j := i + 1; j < len(dirs); j++ {
					db := dirs[j]
					pr := pair{da, db}
					if counts[pr] == nil {
						counts[pr] = map[string]int{}
					}
					counts[pr][base] = g.Lines
					lines[pr] += ca * dm[db] * g.Lines
				}
			}
		}
	}
	var out []MirroredDirs
	for pr, files := range counts {
		if len(files) < 2 {
			continue
		}
		shared := make([]string, 0, len(files))
		for f := range files {
			shared = append(shared, f)
		}
		sort.Strings(shared)
		out = append(out, MirroredDirs{DirA: pr.a, DirB: pr.b, SharedFiles: shared, TotalLines: lines[pr]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalLines != out[j].TotalLines {
			return out[i].TotalLines > out[j].TotalLines
		}
		if out[i].DirA != out[j].DirA {
			return out[i].DirA < out[j].DirA
		}
		return out[i].DirB < out[j].DirB
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// Doc renders the run into a report envelope.
func (r *Result) Doc(threshold float64, failOnIssues, fragments bool, elapsed int64) *report.Doc {
	doc := report.NewDoc("dupes")
	stats := map[string]any{
		"files_analyzed":         r.Stats.FilesAnalyzed,
		"analyzed_lines":         r.Stats.AnalyzedLines,
		"duplicated_lines":       r.Stats.DuplicatedLines,
		"files_with_duplication": r.Stats.FilesWithDuplication,
		"clone_groups":           r.Stats.CloneGroups,
		"clone_families":         r.Stats.CloneFamilies,
		"duplication_percentage": r.Stats.DuplicationPercentage,
	}
	if r.CloneGroupsIgnored > 0 {
		stats["clone_groups_ignored"] = r.CloneGroupsIgnored
	}
	doc.Envelope["stats"] = stats
	if len(r.MirroredDirs) > 0 {
		doc.Envelope["mirrored_directories"] = r.MirroredDirs
	}
	groupsJSON := make([]any, 0, len(r.Groups))
	for _, g := range r.Groups {
		insts := make([]any, 0, len(g.Instances))
		for _, in := range g.Instances {
			m := map[string]any{
				"file": in.Path, "start_line": in.StartLine, "end_line": in.EndLine,
				"start_col": in.StartCol, "end_col": in.EndCol,
			}
			if in.Fragment != "" && fragments {
				m["fragment"] = in.Fragment
			}
			insts = append(insts, m)
		}
		groupsJSON = append(groupsJSON, map[string]any{
			"fingerprint": g.Fingerprint, "tokens": g.Tokens, "lines": g.Lines,
			"score": round2(g.Score), "spread": g.Spread, "instances": insts,
			"actions": []any{map[string]any{
				"type":         "extract-function",
				"description":  fmt.Sprintf("Extract the %d shared lines into one helper.", g.Lines),
				"note":         fmt.Sprintf("Estimated saving: %d lines.", g.Lines*(len(g.Instances)-1)),
				"auto_fixable": false,
			}},
		})
	}
	doc.Envelope["clone_groups"] = groupsJSON
	fams := make([]any, 0, len(r.Families))
	for _, f := range r.Families {
		fams = append(fams, map[string]any{"fingerprint": f.Fingerprint, "tokens": f.Tokens, "groups": f.Groups})
	}
	doc.Envelope["clone_families"] = fams
	doc.Envelope["clone_groups_shown"] = len(r.Groups)
	doc.Envelope["clone_groups_omitted"] = 0
	doc.Envelope["clone_families_shown"] = len(r.Families)
	doc.Envelope["clone_families_omitted"] = 0
	doc.ElapsedMS = elapsed
	// Shared-format findings.
	for _, g := range r.Groups {
		var files []string
		locations := make([]any, 0, len(g.Instances))
		seenF := map[string]bool{}
		for _, in := range g.Instances {
			locations = append(locations, map[string]any{
				"file": in.Path, "start_line": in.StartLine, "end_line": in.EndLine,
			})
			if !seenF[in.Path] {
				seenF[in.Path] = true
				files = append(files, in.Path)
			}
		}
		doc.Findings = append(doc.Findings, &report.Finding{
			Kind: "clone-group", Rule: "duplicated-code",
			Path: g.Instances[0].Path, Line: g.Instances[0].StartLine,
			Message:  fmt.Sprintf("%d lines duplicated across %d places (%s)", g.Lines, len(g.Instances), g.Fingerprint),
			Severity: config.Warn,
			ID:       g.Fingerprint,
			Extra: map[string]any{
				"fingerprint": g.Fingerprint, "instances": len(g.Instances),
				"lines": g.Lines, "tokens": g.Tokens, "files": files,
				"locations": locations,
			},
		})
	}
	if threshold > 0 {
		status := "passed"
		if r.Stats.DuplicationPercentage > threshold {
			status = "failed"
		}
		doc.Gates["duplication-threshold"] = &report.Gate{
			Status: status, Enforced: true,
			Observed: r.Stats.DuplicationPercentage, Threshold: threshold,
		}
	}
	if failOnIssues {
		status := "passed"
		if len(r.Groups) > 0 {
			status = "failed"
		}
		doc.Gates["duplication-findings"] = &report.Gate{
			Status: status, Enforced: true, Observed: len(r.Groups), Threshold: 0,
		}
	}
	return doc
}

// ---------------------------------------------------------------------------
// Baseline.
// ---------------------------------------------------------------------------

// Baseline is the saved dupes baseline keyed by "<fingerprint>:<count>".
type Baseline struct {
	Kind    string         `json:"kind"`
	Version string         `json:"version,omitempty"`
	SavedBy string         `json:"saved_by,omitempty"`
	Entries map[string]int `json:"entries"`
}

// LoadBaseline reads a dupes baseline file.
func LoadBaseline(p string) (*Baseline, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("invalid baseline %s: %w", p, err)
	}
	if b.Entries == nil {
		b.Entries = map[string]int{}
	}
	return &b, nil
}

// SaveBaseline writes the run as a baseline.
func SaveBaseline(p string, r *Result, ver string) error {
	b := Baseline{Kind: "dupes", Version: ver, SavedBy: "dupes", Entries: map[string]int{}}
	for _, g := range r.Groups {
		b.Entries[fmt.Sprintf("%s:%d", g.Fingerprint, len(g.Instances))]++
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o644)
}

// ApplyBaseline masks clone groups the baseline covers and counts stale keys.
func ApplyBaseline(r *Result, b *Baseline) (stale int) {
	counts := map[string]int{}
	for k, n := range b.Entries {
		counts[k] = n
	}
	var kept []Group
	for _, g := range r.Groups {
		key := fmt.Sprintf("%s:%d", g.Fingerprint, len(g.Instances))
		if counts[key] > 0 {
			counts[key]--
			continue
		}
		kept = append(kept, g)
	}
	for _, n := range counts {
		if n > 0 {
			stale++
		}
	}
	r.Groups = kept
	r.Stats.CloneGroups = len(kept)
	return stale
}

// Staleness reports how much of a loaded baseline still matches.
type Staleness struct {
	BaselineEntries int `json:"baseline_entries"`
	StaleEntries    int `json:"stale_entries"`
	CurrentEntries  int `json:"current_findings"`
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

func importSkips(ff *facts.FileFacts, enabled bool) [][2]int {
	if !enabled {
		return nil
	}
	var ranges [][2]int
	inBlock := false
	var block [2]int
	src := ff.Src
	lineNum := 0
	for len(src) > 0 {
		lineNum++
		var ln string
		if nl := strings.IndexByte(src, '\n'); nl >= 0 {
			ln = src[:nl]
			src = src[nl+1:]
		} else {
			ln = src
			src = ""
		}
		t := strings.TrimSpace(ln)
		switch {
		case !inBlock && strings.HasPrefix(t, "import ("):
			inBlock = true
			block = [2]int{lineNum, lineNum}
		case inBlock:
			block[1] = lineNum
			if strings.Contains(t, ")") {
				ranges = append(ranges, block)
				inBlock = false
			}
		case strings.HasPrefix(t, "import ") && !inBlock:
			ranges = append(ranges, [2]int{lineNum, lineNum})
		}
	}
	return ranges
}

func inLines(line int, ranges [][2]int) bool {
	for _, r := range ranges {
		if line >= r[0] && line <= r[1] {
			return true
		}
	}
	return false
}

func lineEndCol(src string, line int) int {
	start := lineOffset(src, line)
	if start >= len(src) {
		return 0
	}
	if idx := strings.IndexByte(src[start:], '\n'); idx >= 0 {
		return idx
	}
	return len(src) - start
}

func lineOffset(src string, line int) int {
	if line <= 1 {
		return 0
	}
	off, cur := 0, 1
	for off < len(src) && cur < line {
		if src[off] == '\n' {
			cur++
		}
		off++
	}
	if cur < line {
		return len(src)
	}
	return off
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func round2(v float64) float64 { return float64(int(v*100+0.5)) / 100 }

func sortedFiles(p *facts.Project) []*facts.FileFacts { return p.NonTestFiles() }

// DivergedCloneSiblings reports clone groups where at least one instance sits
// in changedSet while at least one sibling instance sits in an unchanged file.
func DivergedCloneSiblings(groups []Group, changedSet map[string]bool, cfg *config.Config) []*report.Finding {
	const rule = "diverged-clone-sibling"
	if cfg == nil || !cfg.RuleEnabled(rule) || len(changedSet) == 0 {
		return nil
	}
	var out []*report.Finding
	for _, g := range groups {
		var changedInsts []Instance
		var untouchedSiblings []string
		for _, in := range g.Instances {
			if changedSet[in.Path] {
				changedInsts = append(changedInsts, in)
			} else {
				untouchedSiblings = append(untouchedSiblings, fmt.Sprintf("%s:%d-%d", in.Path, in.StartLine, in.EndLine))
			}
		}
		if len(changedInsts) == 0 || len(untouchedSiblings) == 0 {
			continue
		}
		for _, ci := range changedInsts {
			sev := cfg.RuleSeverity(rule, ci.Path)
			if sev == config.Off {
				continue
			}
			out = append(out, &report.Finding{
				Kind: "diverged-clone-sibling", Rule: rule,
				Path: ci.Path, Line: ci.StartLine, Col: ci.StartCol,
				Message:  fmt.Sprintf("Clone group %s was modified in %s while sibling(s) %s were not updated", g.Fingerprint, ci.Path, strings.Join(untouchedSiblings, ", ")),
				Severity: sev,
				ID:       report.Fingerprint("diverged-clone-sibling", ci.Path, g.Fingerprint, fmt.Sprint(ci.StartLine)),
				Extra: map[string]any{
					"symbol":      g.Fingerprint,
					"fingerprint": g.Fingerprint,
					"siblings":    untouchedSiblings,
				},
			})
		}
	}
	return out
}
