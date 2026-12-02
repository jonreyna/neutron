package filter

import (
	"fmt"
	"path"
	"strings"
)

// pattern is one compiled exclude rule.
type pattern struct {
	// raw is the original pattern string reported on matches.
	raw string
	// segments holds normalized slash-separated pattern segments.
	segments []string
	// anchored reports whether segments match from the sync root (true) or
	// against the basename at any depth (false).
	anchored bool
	// dirOnly restricts matches to directories when true.
	dirOnly bool
}

const (
	// doubleStar matches zero or more path segments.
	doubleStar = "**"
	// singleStar matches any single path segment.
	singleStar = "*"
)

// compilePattern parses and validates one exclude pattern string.
func compilePattern(raw string) (pattern, error) {

	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return pattern{}, fmt.Errorf("%w: empty pattern", ErrInvalidPattern)
	}

	dirOnly := strings.HasSuffix(cleaned, "/")
	cleaned = strings.TrimRight(cleaned, "/")
	if cleaned == "" {
		return pattern{}, fmt.Errorf("%w: %q", ErrInvalidPattern, raw)
	}

	anchored := strings.HasPrefix(cleaned, "/")
	cleaned = strings.TrimLeft(cleaned, "/")
	if cleaned == "" {
		return pattern{}, fmt.Errorf("%w: %q", ErrInvalidPattern, raw)
	}

	if strings.Contains(cleaned, "/") {
		anchored = true
	}

	rawSegs := strings.Split(cleaned, "/")
	segs, err := normalizePatternSegments(raw, rawSegs)
	if err != nil {
		return pattern{}, err
	}

	return pattern{
		raw:      raw,
		segments: segs,
		anchored: anchored,
		dirOnly:  dirOnly,
	}, nil
}

// normalizePatternSegments validates each segment with [path.Match],
// collapses adjacent "**" segments, and ensures trailing "a/**" matches
// children under "a" rather than "a" itself.
func normalizePatternSegments(raw string, rawSegs []string) ([]string, error) {

	segs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if err := validatePatternSegment(raw, seg); err != nil {
			return nil, err
		}

		if seg == doubleStar && len(segs) > 0 && segs[len(segs)-1] == doubleStar {
			continue
		}

		segs = append(segs, seg)
	}

	if len(segs) > 1 && segs[len(segs)-1] == doubleStar {
		segs = append(segs[:len(segs)-1], singleStar, doubleStar)
	}

	return segs, nil
}

// validatePatternSegment verifies one non-empty pattern segment against
// [path.Match].
func validatePatternSegment(raw, seg string) error {

	if seg == "" {
		return fmt.Errorf("%w: empty segment in %q", ErrInvalidPattern, raw)
	}

	if seg == doubleStar {
		return nil
	}

	if _, err := path.Match(seg, ""); err != nil {
		return fmt.Errorf("%w: %q: %w", ErrInvalidPattern, raw, err)
	}

	return nil
}

// match reports whether p excludes pathSegs for the given entry kind.
func (p *pattern) match(pathSegs []string, kind EntryKind) bool {

	if len(pathSegs) == 0 {
		return false
	}

	if p.dirOnly && kind != KindDir {
		return false
	}

	if !p.anchored {
		return segmentMatches(p.segments[0], pathSegs[len(pathSegs)-1])
	}

	return matchSegments(p.segments, pathSegs)
}

// matchSegments matches pat against segs using [path.Match] per segment with
// "**" spanning zero or more segments in O(len(pat)*len(segs)) worst-case
// time without exponential backtracking.
func matchSegments(pat, segs []string) bool {

	pi, si := 0, 0
	starPat, starSeg := -1, 0

	for si < len(segs) {
		if pi < len(pat) && pat[pi] == doubleStar {
			starPat = pi
			starSeg = si
			pi++

			continue
		}

		if pi < len(pat) && segmentMatches(pat[pi], segs[si]) {
			pi++
			si++

			continue
		}

		if starPat >= 0 {
			pi = starPat + 1
			starSeg++
			si = starSeg

			continue
		}

		return false
	}

	for pi < len(pat) && pat[pi] == doubleStar {
		pi++
	}

	return pi == len(pat)
}

// segmentMatches evaluates a pre-validated [path.Match] pattern against one
// path segment.
func segmentMatches(patSeg, name string) bool {

	matched, err := path.Match(patSeg, name)

	return err == nil && matched
}
