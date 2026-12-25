// Package source reads the audited source tree: repository-relative paths only, symlinks may not leave the tree,
// nothing is executed.
package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"
)

const (
	MaxFileBytes    = 16 << 20
	snippetContext  = 3
	snippetLineRune = 300
)

// NotExist is the reason Open gives for a file that is not there. Any other reason (an unreadable directory, a
// symlink loop, a path outside the source) means the file could not be inspected, which is not the same thing.
const NotExist = "file does not exist in the audited source"

// File is one audited file as it was when a finding was stored.
type File struct {
	Lines  []string
	SHA256 string
}

// Reader resolves repository-relative paths inside the audit target. It only reads: a symlink that leaves
// the target is refused, and nothing is ever executed.
type Reader struct {
	root  string
	cache map[string]*File
	fail  map[string]string
}

func New(target string) (*Reader, error) {
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, err
	}
	return &Reader{root: root, cache: map[string]*File{}, fail: map[string]string{}}, nil
}

func (r *Reader) Open(rel string) (*File, string) {
	if f, ok := r.cache[rel]; ok {
		return f, ""
	}
	if why, ok := r.fail[rel]; ok {
		return nil, why
	}
	f, why := r.read(rel)
	if f == nil {
		r.fail[rel] = why
	} else {
		r.cache[rel] = f
	}
	return f, why
}

func (r *Reader) read(rel string) (*File, string) {
	full := filepath.Join(r.root, filepath.FromSlash(rel))
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, NotExist
		}
		return nil, "the path could not be resolved: " + err.Error()
	}
	if relp, err := filepath.Rel(r.root, real); err != nil || relp == ".." || strings.HasPrefix(relp, ".."+string(filepath.Separator)) {
		return nil, "path resolves outside the audited source"
	}
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() {
		return nil, "not a regular file"
	}
	if st.Size() > MaxFileBytes {
		return nil, fmt.Sprintf("file is larger than %d MiB", MaxFileBytes>>20)
	}
	raw, err := os.ReadFile(real)
	if err != nil {
		return nil, "cannot be read: " + err.Error()
	}
	sum := sha256.Sum256(raw)
	text := strings.ToValidUTF8(string(raw), "�")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var lines []string
	if len(text) > 0 {
		lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, "binary file; only text source can be cited"
	}
	return &File{Lines: lines, SHA256: hex.EncodeToString(sum[:])}, ""
}

// snippet returns the lines around line (1-based) or an error text when the line does not exist.
func (f *File) Snippet(line int) (Snippet, string) {
	if line < 1 || line > len(f.Lines) {
		return Snippet{}, fmt.Sprintf("line %d is outside the file (%d lines)", line, len(f.Lines))
	}
	start, end := line-snippetContext, line+snippetContext
	if start < 1 {
		start = 1
	}
	if end > len(f.Lines) {
		end = len(f.Lines)
	}
	s := Snippet{StartLine: start}
	for _, l := range f.Lines[start-1 : end] {
		if utf8.RuneCountInString(l) > snippetLineRune {
			l = string([]rune(l)[:snippetLineRune])
			s.Truncated = true
		}
		s.Lines = append(s.Lines, l)
	}
	return s, ""
}

// Snippet is source text frozen at the moment a finding was stored.
type Snippet struct {
	StartLine int      `json:"start_line"`
	Lines     []string `json:"lines"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Window returns up to radius lines on each side of line, for readers that want more context than a snippet.
func (f *File) Window(line, radius int) (Snippet, string) {
	if line < 1 || line > len(f.Lines) {
		return Snippet{}, fmt.Sprintf("line %d is outside the file (%d lines)", line, len(f.Lines))
	}
	start, end := line-radius, line+radius
	if start < 1 {
		start = 1
	}
	if end > len(f.Lines) {
		end = len(f.Lines)
	}
	s := Snippet{StartLine: start}
	for _, l := range f.Lines[start-1 : end] {
		if utf8.RuneCountInString(l) > snippetLineRune {
			l = string([]rune(l)[:snippetLineRune])
			s.Truncated = true
		}
		s.Lines = append(s.Lines, l)
	}
	return s, ""
}
