package hexregistry

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

type termParser struct{ rest string }
type pair struct {
	key   string
	value any
}
type atom string
type charlist string

func (p *termParser) take(token string) bool {
	p.rest = strings.TrimLeft(p.rest, " \r\n\t")
	if !strings.HasPrefix(p.rest, token) {
		return false
	}
	p.rest = p.rest[len(token):]
	return true
}

// Mix emits a bounded subset of Erlang terms: binary strings, key/value
// tuples, lists, charlists, atoms and integers. Consume the entire metadata file, so an
// identity or requirements field cannot be hidden behind malformed terms.
func (p *termParser) term(depth int) (any, error) {
	if depth > 24 {
		return nil, ErrArchive
	}
	switch {
	case p.take("{"):
		key, err := p.term(depth + 1)
		text, ok := key.(string)
		if err != nil || !ok || !p.take(",") {
			return nil, ErrArchive
		}
		value, err := p.term(depth + 1)
		if err != nil || !p.take("}") {
			return nil, ErrArchive
		}
		return pair{text, value}, nil
	case p.take("["):
		var items []any
		if p.take("]") {
			return items, nil
		}
		for {
			item, err := p.term(depth + 1)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
			if p.take("]") {
				return items, nil
			}
			if !p.take(",") {
				return nil, ErrArchive
			}
		}
	case p.take("<<"):
		return p.binary()
	case strings.HasPrefix(p.rest, `"`):
		// An Erlang charlist is not a binary; keep it distinct.
		text, err := p.quoted()
		return charlist(text), err
	default:
		length := 0
		for length < len(p.rest) && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789-", rune(p.rest[length])) {
			length++
		}
		if length == 0 {
			return nil, ErrArchive
		}
		text := p.rest[:length]
		p.rest = p.rest[length:]
		if text[0] == '-' || (text[0] >= '0' && text[0] <= '9') {
			return strconv.ParseInt(text, 10, 64)
		}
		return atom(text), nil
	}
}

func (p *termParser) quoted() (string, error) {
	if !p.take(`"`) {
		return "", ErrArchive
	}
	var buf strings.Builder
	for i := 0; i < len(p.rest); i++ {
		ch := p.rest[i]
		switch ch {
		case '"':
			p.rest = p.rest[i+1:]
			return buf.String(), nil
		case '\\':
			i++
			if i == len(p.rest) {
				return "", ErrArchive
			}
			ch = p.rest[i]
			switch ch {
			case 'n':
				ch = '\n'
			case 'r':
				ch = '\r'
			case 't':
				ch = '\t'
			case '\\', '"':
			default:
				return "", ErrArchive
			}
		}
		buf.WriteByte(ch)
	}
	return "", ErrArchive
}

func (p *termParser) binary() (string, error) {
	if p.take(">>") {
		return "", nil
	}
	if strings.HasPrefix(p.rest, `"`) {
		text, err := p.quoted()
		unicode := p.take("/utf8")
		if err != nil || !p.take(">>") || (!unicode && len(text) != utf8.RuneCountInString(text)) {
			return "", ErrArchive
		}
		return text, nil
	}
	var buf strings.Builder
	for {
		number, err := p.termNumber()
		if err != nil {
			return "", ErrArchive
		}
		buf.WriteByte(byte(number))
		if p.take(">>") {
			return buf.String(), nil
		}
		if !p.take(",") {
			return "", ErrArchive
		}
	}
}

func (p *termParser) termNumber() (uint64, error) {
	p.rest = strings.TrimLeft(p.rest, " \r\n\t")
	n := 0
	for n < len(p.rest) && p.rest[n] >= '0' && p.rest[n] <= '9' {
		n++
	}
	number, err := strconv.ParseUint(p.rest[:n], 10, 8)
	p.rest = p.rest[n:]
	return number, err
}

func pairMap(values []any) (map[string]any, error) {
	fields := make(map[string]any, len(values))
	for _, value := range values {
		field, ok := value.(pair)
		if _, exists := fields[field.key]; !ok || exists {
			return nil, ErrArchive
		}
		fields[field.key] = field.value
	}
	return fields, nil
}

var requirementJoin = regexp.MustCompile(`[ \t]+(?:and|or)[ \t]+`)
var requirementClause = regexp.MustCompile(`^(~>|==|!=|>=|<=|>|<)?[ \t]*([0-9][0-9a-zA-Z.+-]*)$`)

func validRequirement(text string) bool {
	if len(text) > 256 {
		return false
	}
	for _, clause := range requirementJoin.Split(text, -1) {
		parts := requirementClause.FindStringSubmatch(strings.TrimSpace(clause))
		if len(parts) == 0 || !semver.IsValid("v"+parts[2]) {
			return false
		}
		version := parts[2]
		if suffix := strings.IndexAny(version, "-+"); suffix >= 0 {
			version = version[:suffix]
		}
		switch strings.Count(version, ".") {
		case 2:
		case 1:
			if parts[1] != "~>" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func parseMetadata(raw string) (release, error) {
	if !utf8.ValidString(raw) {
		return release{}, ErrArchive
	}
	p := termParser{rest: raw}
	var values []any
	for strings.TrimSpace(p.rest) != "" {
		value, err := p.term(0)
		if err != nil || !p.take(".") {
			return release{}, ErrArchive
		}
		values = append(values, value)
	}
	fields, err := pairMap(values)
	name, _ := fields["name"].(string)
	version, _ := fields["version"].(string)
	if err != nil || !packageName.MatchString(name) || !validVersion(version) {
		return release{}, ErrArchive
	}
	result := release{Name: name, Version: version}
	if rawRequirements, exists := fields["requirements"]; exists {
		requirements, ok := rawRequirements.([]any)
		if !ok || len(requirements) > 64 {
			return release{}, ErrArchive
		}
		seen := make(map[string]bool, len(requirements))
		for _, entry := range requirements {
			var dep dependency
			var err error
			switch item := entry.(type) {
			case pair: // package name keyed requirements
				options, ok := item.value.([]any)
				if !ok {
					return release{}, ErrArchive
				}
				dep, err = parseDependency(item.key, options)
			case []any: // list of records emitted by Mix
				dep, err = parseDependency("", item)
			default:
				err = ErrArchive
			}
			if err != nil || seen[dep.Package] {
				return release{}, ErrArchive
			}
			seen[dep.Package] = true
			result.Dependencies = append(result.Dependencies, dep)
		}
	}
	return result, nil
}

func parseDependency(name string, options []any) (dependency, error) {
	fields, err := pairMap(options)
	if err != nil {
		return dependency{}, err
	}
	if value, exists := fields["name"]; exists {
		text, ok := value.(string)
		if !ok || (name != "" && name != text) {
			return dependency{}, ErrArchive
		}
		name = text
		delete(fields, "name")
	}
	if !packageName.MatchString(name) {
		return dependency{}, ErrArchive
	}
	d := dependency{Package: name, App: name}
	for key, value := range fields {
		text, isText := value.(string)
		switch key {
		case "app":
			if !isText || !packageName.MatchString(text) {
				return dependency{}, ErrArchive
			}
			d.App = text
		case "requirement":
			if !isText || !validRequirement(text) {
				return dependency{}, ErrArchive
			}
			d.Requirement = text
		case "repository":
			if value == atom("nil") {
				continue
			}
			if !isText || !repoName.MatchString(text) {
				return dependency{}, ErrArchive
			}
			d.Repository = text
		case "optional":
			if value != atom("true") && value != atom("false") {
				return dependency{}, ErrArchive
			}
			d.Optional = value == atom("true")
		default:
			return dependency{}, ErrArchive
		}
	}
	if d.Requirement == "" {
		return dependency{}, ErrArchive
	}
	return d, nil
}
