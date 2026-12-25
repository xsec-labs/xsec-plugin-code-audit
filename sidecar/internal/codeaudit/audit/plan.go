package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PlanInput is what Plan needs.
type PlanInput struct {
	Target string
	Passes int // 0 = DefaultPasses
	Scope  Scope
	// Profile only scales the estimate: quick, standard, deep.
	Profile string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "target": true, "out": true,
	".next": true, ".nuxt": true, ".venv": true, "venv": true, "__pycache__": true, "third_party": true, "testdata": true,
	"fixtures": true, "coverage": true, ".idea": true, ".gradle": true, ".cache": true, "bower_components": true,
}

var configExt = map[string]bool{".yml": true, ".yaml": true, ".tf": true, ".toml": true, ".json": true, ".gradle": true, ".xml": true, ".properties": true}

type unit struct {
	Path  string
	Bytes int64
	Files int
	Langs map[string]int
}

type scan struct {
	units     map[string]*unit // top-level dir (or ".") -> unit
	sub       map[string]map[string]*unit
	files     int
	bytes     int64
	langs     map[string]int
	truncated bool
}

func (s *scan) add(rel string, size int64, lang string) {
	parts := strings.Split(rel, "/")
	top := "."
	if len(parts) > 1 {
		top = parts[0]
	}
	u := s.units[top]
	if u == nil {
		u = &unit{Path: top, Langs: map[string]int{}}
		s.units[top] = u
	}
	u.Bytes += size
	u.Files++
	if lang != "" {
		u.Langs[lang]++
		s.langs[lang]++
	}
	if len(parts) > 2 {
		m := s.sub[top]
		if m == nil {
			m = map[string]*unit{}
			s.sub[top] = m
		}
		key := top + "/" + parts[1]
		su := m[key]
		if su == nil {
			su = &unit{Path: key, Langs: map[string]int{}}
			m[key] = su
		}
		su.Bytes += size
		su.Files++
	} else if len(parts) == 2 {
		m := s.sub[top]
		if m == nil {
			m = map[string]*unit{}
			s.sub[top] = m
		}
		key := top + "/*"
		su := m[key]
		if su == nil {
			su = &unit{Path: key, Langs: map[string]int{}}
			m[key] = su
		}
		su.Bytes += size
		su.Files++
	}
	s.files++
	s.bytes += size
}

func (s *Scope) inScope(rel string, changed map[string]bool) bool {
	switch s.Mode {
	case "paths":
		for _, p := range s.Paths {
			p = strings.Trim(filepath.ToSlash(p), "/")
			if p == "" || p == "." || rel == p || strings.HasPrefix(rel, p+"/") {
				return true
			}
		}
		return false
	case "diff":
		return changed[rel]
	}
	return true
}

func scanTarget(target string, scope Scope) (*scan, error) {
	st, err := os.Stat(target)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("target %s is not an accessible directory", target)
	}
	// WalkDir does not follow a symlink at the root (/tmp is one on macOS): walk the resolved directory
	if real, rerr := filepath.EvalSymlinks(target); rerr == nil {
		target = real
	}
	changed := map[string]bool{}
	for _, f := range scope.ChangedFiles {
		changed[filepath.ToSlash(f)] = true
	}
	s := &scan{units: map[string]*unit{}, sub: map[string]map[string]*unit{}, langs: map[string]int{}}
	deadline := time.Now().Add(ScanBudgetMs * time.Millisecond)
	errStop := errors.New("stop")
	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != target && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") && d.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if s.files >= ScanMaxFiles || time.Now().After(deadline) {
			s.truncated = true
			return errStop
		}
		rel, err := filepath.Rel(target, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		ext := strings.ToLower(filepath.Ext(rel))
		lang, isSrc := langOfExt[ext]
		if !isSrc && !configExt[ext] && filepath.Base(rel) != "Dockerfile" {
			return nil
		}
		if !scope.inScope(rel, changed) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 4<<20 {
			return nil
		}
		s.add(rel, info.Size(), lang)
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, err
	}
	return s, nil
}

// allocation returns how many passes of each kind a plan of n passes has.
func allocation(n, nClasses int) (global, class, module int) {
	if n <= 3 {
		return n, 0, 0
	}
	global = int(math.Round(float64(n) * GlobalShare))
	if global < 1 {
		global = 1
	}
	if global > MaxGlobal {
		global = MaxGlobal
	}
	class = int(math.Round(float64(n) * ClassShare))
	if class > nClasses {
		class = nClasses
	}
	module = n - global - class
	if module < 0 {
		module = 0
		class = n - global
	}
	return
}

func relevantClasses(langs map[string]int) []string {
	var out []string
	for _, c := range Classes {
		if len(c.Langs) == 0 {
			out = append(out, c.ID)
			continue
		}
		for _, l := range c.Langs {
			if langs[l] > 0 {
				out = append(out, c.ID)
				break
			}
		}
	}
	return out
}

// RootUnit is the module unit of the files directly in the repository root. It is never "." : that means the whole
// repository and must not be mistaken for coverage of everything.
const RootUnit = "./*"

var globalViews = []string{"dataflow", "boundary", "secrets"}

// BuildPlan divides the work of one audit. It reads the directory tree only and is deterministic: the same input
// gives the same plan.
func BuildPlan(in PlanInput) (Plan, error) {
	n := in.Passes
	if n == 0 {
		n = DefaultPasses
	}
	if n < 1 || n > MaxPasses {
		return Plan{}, fmt.Errorf("passes must be between 1 and %d", MaxPasses)
	}
	if !filepath.IsAbs(in.Target) {
		return Plan{}, errors.New("target must be an absolute directory path")
	}
	switch in.Scope.Mode {
	case "", "repo", "paths", "diff":
	default:
		return Plan{}, fmt.Errorf("unknown scope mode %q", in.Scope.Mode)
	}
	sc, err := scanTarget(in.Target, in.Scope)
	if err != nil {
		return Plan{}, err
	}
	if sc.files == 0 {
		if in.Scope.Mode == "diff" && len(in.Scope.ChangedFiles) > 0 {
			return Plan{}, errors.New("the diff changes no source file that still exists (it only deletes files): there is nothing to audit")
		}
		return Plan{}, errors.New("no source files found in the audit scope")
	}
	classes := relevantClasses(sc.langs)
	g, c, m := allocation(n, len(classes))
	bins := packUnits(sc, m)

	var gl, cl, ml []PassPlan
	for k := 0; k < g; k++ {
		gl = append(gl, PassPlan{Kind: "global", Units: []string{"."}, FocusClasses: []string{}, Seed: k / len(globalViews), Prompt: ""}) // the view is kept in FocusClasses-free form: prompts read it from View

		gl[k].FocusClasses = []string{"view:" + globalViews[k%len(globalViews)]}
	}
	for j := 0; j < c; j++ {
		cl = append(cl, PassPlan{Kind: "class", Units: []string{"."}, FocusClasses: []string{classes[j%len(classes)]}, Seed: j / len(classes)})
	}
	for i := 0; i < m; i++ {
		bin := bins[i%len(bins)]
		ml = append(ml, PassPlan{Kind: "module", Units: append([]string(nil), bin...), FocusClasses: []string{}, Seed: i / len(bins)})
	}
	var passes []PassPlan
	for len(gl)+len(cl)+len(ml) > 0 {
		for _, lst := range []*[]PassPlan{&gl, &cl, &ml} {
			if len(*lst) > 0 {
				passes = append(passes, (*lst)[0])
				*lst = (*lst)[1:]
			}
		}
	}
	for i := range passes {
		passes[i].PassID = fmt.Sprintf("p%02d", i+1)
	}
	return Plan{Passes: passes, Estimate: estimate(sc, passes, in.Profile)}, nil
}

// packUnits splits the scan into m groups of similar size (greedy, largest first). A top-level directory that is
// larger than an even share is replaced by its subdirectories.
func packUnits(sc *scan, m int) [][]string {
	if m < 1 {
		return [][]string{{RootUnit}}
	}
	share := sc.bytes / int64(m)
	var all []*unit
	for top, u := range sc.units {
		if m > 1 && u.Bytes > share && len(sc.sub[top]) > 1 {
			for _, su := range sc.sub[top] {
				all = append(all, su)
			}
			continue
		}
		all = append(all, u)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Bytes != all[j].Bytes {
			return all[i].Bytes > all[j].Bytes
		}
		return all[i].Path < all[j].Path
	})
	nb := m
	if len(all) < nb {
		nb = len(all)
	}
	bins := make([][]string, nb)
	load := make([]int64, nb)
	for _, u := range all {
		best := 0
		for i := 1; i < nb; i++ {
			if load[i] < load[best] {
				best = i
			}
		}
		path := u.Path
		if path == "." {
			path = RootUnit // the files directly in the repository root, not the whole repository
		}
		bins[best] = append(bins[best], path)
		load[best] += u.Bytes
	}
	for i := range bins {
		sort.Strings(bins[i])
	}
	return bins
}

func estimate(sc *scan, passes []PassPlan, profile string) Estimate {
	factor := 1.0
	switch profile {
	case "quick":
		factor = 0.6
	case "deep":
		factor = 1.6
	}
	perPass := int64(0)
	if len(passes) > 0 {
		perPass = sc.bytes / 4
		if len(passes) > 1 {
			perPass = perPass * 3 / int64(len(passes)) / 2 // a pass reads roughly its share, plus overlap
		}
		if perPass > 600000 {
			perPass = 600000
		}
		perPass = int64(float64(perPass+60000) * factor)
	}
	return Estimate{Passes: len(passes), Files: sc.files, SourceBytes: sc.bytes, EstTokensPerPass: perPass, Truncated: sc.truncated}
}
