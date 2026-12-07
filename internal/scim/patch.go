package scim

import (
	"encoding/json"
	"regexp"
	"strings"
)

type operation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

var memberPath = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([0-9a-f-]{36})"\s*\]$`)

func applyPatch(collection string, resource Resource, operations []operation) (Resource, error) {
	for _, op := range operations {
		action, path := strings.ToLower(op.Op), strings.ToLower(op.Path)
		if action != "add" && action != "replace" && action != "remove" {
			return resource, ErrInvalid
		}
		if path == "" && action != "remove" {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &fields); err != nil || len(fields) == 0 {
				return resource, ErrInvalid
			}
			var nested []operation
			for field, value := range fields {
				nested = append(nested, operation{Op: action, Path: field, Value: value})
			}
			for _, field := range nested {
				if field.Path == "" {
					return resource, ErrInvalid
				}
			}
			var err error
			resource, err = applyPatch(collection, resource, nested)
			if err != nil {
				return resource, err
			}
			continue
		}
		if collection == groups && (path == "members" || memberPath.MatchString(path)) {
			members, err := patchMembers(*resource.Members, action, path, op.Value)
			if err != nil {
				return resource, err
			}
			resource.Members = &members
			continue
		}
		if action == "remove" {
			return resource, ErrInvalid
		}
		var destination any
		switch {
		case path == "externalid":
			var external string
			if json.Unmarshal(op.Value, &external) != nil || external != resource.ExternalID {
				return resource, ErrInvalid
			}
			continue
		case path == "schemas":
			var schemas []string
			if json.Unmarshal(op.Value, &schemas) != nil || len(schemas) != 1 || schemas[0] != userSchema(collection) {
				return resource, ErrInvalid
			}
			continue
		case path == "displayname":
			destination = &resource.DisplayName
		case collection == users && path == "username":
			destination = &resource.UserName
		case collection == users && path == "active":
			destination = &resource.Active
		default:
			return resource, ErrInvalid
		}
		if string(op.Value) == "null" || json.Unmarshal(op.Value, destination) != nil {
			return resource, ErrInvalid
		}
	}
	return resource, nil
}

func patchMembers(current []Member, action, path string, value json.RawMessage) ([]Member, error) {
	members := make(map[string]Member, len(current))
	if action != "replace" {
		for _, member := range current {
			members[member.Value] = member
		}
	}
	if match := memberPath.FindStringSubmatch(path); match != nil {
		if action != "remove" || !validID(match[1]) {
			return nil, ErrInvalid
		}
		delete(members, match[1])
		return sortMembers(members), nil
	}
	if action == "remove" && len(value) == 0 {
		return []Member{}, nil
	}
	var incoming []Member
	if err := json.Unmarshal(value, &incoming); err != nil || incoming == nil || len(incoming) > maxResources {
		return nil, ErrInvalid
	}
	for _, member := range incoming {
		if !validID(member.Value) {
			return nil, ErrInvalid
		}
		if action == "remove" {
			delete(members, member.Value)
		} else {
			members[member.Value] = member
		}
	}
	return sortMembers(members), nil
}
