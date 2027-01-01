package main

import (
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf8"
)

// escapedFields are the fields auparse types as AUPARSE_TYPE_ESCAPED,
// AUPARSE_TYPE_ESCAPED_FILE or AUPARSE_TYPE_ESCAPED_KEY in auparse/typetab.h.
// Taken from audit-userspace v4.0.2, which is what Debian trixie ships, master
// had the same list at the time of writing this. auditd writes these as hex
// when the value has a space, quote or control character in it and in double
// quotes otherwise. If auditd adds a field to that list it will stay hex here
// until it gets added.
//
// See: https://github.com/linux-audit/audit-userspace/blob/v4.0.2/auparse/typetab.h
var escapedFields = map[string]bool{
	"path":            true,
	"comm":            true,
	"exe":             true,
	"file":            true,
	"name":            true,
	"watch":           true,
	"cwd":             true,
	"cmd":             true,
	"acct":            true,
	"dir":             true,
	"key":             true,
	"vm":              true,
	"old-chardev":     true,
	"new-chardev":     true,
	"old-disk":        true,
	"new-disk":        true,
	"old-fs":          true,
	"new-fs":          true,
	"old-net":         true,
	"new-net":         true,
	"device":          true,
	"cgroup":          true,
	"apparmor":        true,
	"operation":       true,
	"denied_mask":     true,
	"info":            true,
	"profile":         true,
	"requested_mask":  true,
	"old-rng":         true,
	"new-rng":         true,
	"ocomm":           true,
	"grp":             true,
	"new_group":       true,
	"invalid_context": true,
	"sw":              true,
	"root_dir":        true,
	// TTY and USER_TTY keystrokes, auparse types this one as TTY_DATA but it is
	// the same hex encoding.
	"data": true,
}

// maxStringSize caps each decoded string, and maxArgvSize caps all of the
// arguments of one command together. An event still has to fit under
// maxEventSize.
const (
	maxStringSize = 16 * 1024
	maxArgvSize   = 32 * 1024
)

func isEscapedField(kind, key string) bool {
	key = strings.TrimPrefix(key, "msg_")
	if kind == "USER_TTY" && key == "msg" {
		return true
	}

	return escapedFields[key]
}

func isHex(value string) bool {
	if len(value) == 0 || len(value)%2 != 0 {
		return false
	}

	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') &&
			(c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// decodeValue will return the real value of an escaped field. Quoted values are
// already literal. Bare values that are not hex, like (null) or ?, are returned
// as they are. The bool is true when the value was decoded from hex.
func decodeValue(item field) (string, bool) {
	if item.quoted || !isHex(item.value) {
		return item.value, false
	}

	// auparse strips a leading 00 too, that is how the kernel writes abstract
	// unix socket names.
	value := strings.TrimPrefix(item.value, "00")

	decoded, err := hex.DecodeString(value)
	if err != nil {
		return item.value, false
	}

	return string(decoded), true
}

// capString cuts value at limit bytes without splitting a UTF-8 character.
func capString(value string, limit int) (string, bool) {
	if len(value) <= limit {
		return value, false
	}

	end := limit
	for end > 0 && end > limit-utf8.UTFMax && !utf8.RuneStart(value[end]) {
		end--
	}

	return value[:end], true
}

func hexString(value string) string {
	return strings.ToUpper(hex.EncodeToString([]byte(value)))
}

// addField adds one raw field to a record's object, decoding it if it is one
// of the escaped fields.
func addField(result *object, kind string, item field, truncated *bool) {
	if item.nested != nil {
		result.add(item.key, fieldsObject(item.nested))
		return
	}

	if !isEscapedField(kind, item.key) {
		result.add(item.key, item.value)
		return
	}

	value, wasHex := decodeValue(item)
	if item.key == "key" && wasHex {
		// Several rule keys on one event are joined with 0x01. None of our rule
		// keys have commas in them.
		value = strings.ReplaceAll(value, "\x01", ",")
	}

	value, cut := capString(value, maxStringSize)
	if cut {
		*truncated = true
	}

	result.add(item.key, value)
	if wasHex && !utf8.ValidString(value) {
		original, _ := capString(item.value, 2*maxStringSize)
		result.add(item.key+"_hex", original)
	}
}

// addFields adds the enriched part, which is never decoded.
func addFields(result *object, fields []field) {
	for _, item := range fields {
		if item.nested != nil {
			result.add(item.key, fieldsObject(item.nested))
		} else {
			result.add(item.key, item.value)
		}
	}
}

func fieldsObject(fields []field) *object {
	result := &object{}
	addFields(result, fields)
	return result
}

func recordObject(item *record, truncated *bool) *object {
	if item.kind == "PROCTITLE" {
		return proctitleObject(item, truncated)
	}

	result := &object{}
	for _, raw := range item.fields {
		addField(result, item.kind, raw, truncated)
	}

	addFields(result, item.enriched)
	return result
}

// proctitleObject splits proctitle on the NUL bytes between arguments. The
// kernel cuts proctitle at 128 bytes and a process can rewrite its own, so
// EXECVE is the real command line when there is one.
func proctitleObject(item *record, truncated *bool) *object {
	result := &object{}
	for _, raw := range item.fields {
		if raw.key != "proctitle" {
			addField(result, item.kind, raw, truncated)
			continue
		}

		// Not decodeValue, it drops a leading 00 which here is an empty argv[0].
		value, wasHex := raw.value, false
		if !raw.quoted && isHex(raw.value) {
			if decoded, err := hex.DecodeString(raw.value); err == nil {
				value, wasHex = string(decoded), true
			}
		}

		var argv []string
		if wasHex {
			argv = strings.Split(strings.TrimSuffix(value, "\x00"), "\x00")
		} else {
			argv = []string{value}
		}

		argv, cut := capArgv(argv)
		if cut {
			*truncated = true
		}

		result.add("argv", argv)
		result.add("cmdline", capCmdline(argv, truncated))
		if wasHex && !utf8.ValidString(value) {
			original, _ := capString(raw.value, 2*maxArgvSize)
			result.add("proctitle_hex", original)
		}
	}

	addFields(result, item.enriched)
	return result
}

// execveObject merges every EXECVE record of an event into one argv. Each
// argument is aN, unless it was too long for one record. Then the kernel
// writes aN_len with the full length and the argument in chunks as aN[0],
// aN[1] and so on, which can spill over into more EXECVE records.
func execveObject(records []*record, truncated *bool) *object {
	argc := -1
	args := map[int]string{}
	lengths := map[int]int{}
	chunks := map[int]map[int]string{}
	other := &object{}
	highest := -1

	for _, item := range records {
		for _, raw := range item.fields {
			if raw.key == "argc" {
				if n, err := strconv.Atoi(raw.value); err == nil {
					argc = n
				}

				continue
			}

			index, chunk, isLength, ok := parseExecveKey(raw.key)
			if !ok {
				addField(other, item.kind, raw, truncated)
				continue
			}

			highest = max(highest, index)
			switch {
			case isLength:
				if n, err := strconv.Atoi(raw.value); err == nil {
					lengths[index] = n
				}
			case chunk >= 0:
				if chunks[index] == nil {
					chunks[index] = map[int]string{}
				}

				chunks[index][chunk], _ = decodeValue(raw)
			default:
				args[index], _ = decodeValue(raw)
			}
		}
	}

	incomplete := false
	if argc < 0 {
		argc = highest + 1
		incomplete = true
	}

	// Stop at the first missing argument instead of filling gaps, otherwise a
	// record with a0 and a99999999 would have us build a huge argv.
	argv := make([]string, 0, len(args)+len(chunks))
	for n := range argc {
		if parts, ok := chunks[n]; ok {
			var builder strings.Builder
			for i := range len(parts) {
				part, ok := parts[i]
				if !ok {
					incomplete = true
					break
				}

				builder.WriteString(part)
			}

			value := builder.String()
			if length, ok := lengths[n]; ok && length != len(value) {
				incomplete = true
			}

			argv = append(argv, value)
			continue
		}

		value, ok := args[n]
		if !ok {
			break
		}

		argv = append(argv, value)
	}

	if len(argv) != argc || highest >= argc {
		incomplete = true
	}

	valid := true
	for _, value := range argv {
		if !utf8.ValidString(value) {
			valid = false
			break
		}
	}

	result := &object{}
	result.set("argc", strconv.Itoa(argc))
	capped, cut := capArgv(argv)
	if cut {
		*truncated = true
	}

	result.set("argv", capped)
	result.set("cmdline", capCmdline(capped, truncated))
	if !valid {
		originals := make([]string, len(capped))
		for i, value := range capped {
			originals[i] = hexString(value)
		}

		result.set("argv_hex", originals)
	}

	if incomplete {
		result.set("argv_incomplete", true)
	}

	for _, item := range other.members {
		result.add(item.key, item.value)
	}

	return result
}

// parseExecveKey will parse a0, a0_len and a0[1] style keys. chunk is -1 when
// the key is not a chunk.
func parseExecveKey(key string) (index int, chunk int, isLength bool, ok bool) {
	if len(key) < 2 || key[0] != 'a' {
		return 0, 0, false, false
	}

	rest := key[1:]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}

	if end == 0 {
		return 0, 0, false, false
	}

	index, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, 0, false, false
	}

	rest = rest[end:]
	switch {
	case rest == "":
		return index, -1, false, true
	case rest == "_len":
		return index, -1, true, true
	case len(rest) > 2 && rest[0] == '[' && rest[len(rest)-1] == ']':
		chunk, err := strconv.Atoi(rest[1 : len(rest)-1])
		if err != nil || chunk < 0 {
			return 0, 0, false, false
		}

		return index, chunk, false, true
	default:
		return 0, 0, false, false
	}
}

// capArgv caps each argument at maxStringSize and stops adding arguments once
// they add up to maxArgvSize.
func capArgv(argv []string) ([]string, bool) {
	total := 0
	cut := false
	result := make([]string, 0, len(argv))
	for _, value := range argv {
		value, valueCut := capString(value, maxStringSize)
		if valueCut {
			cut = true
		}

		if total+len(value) > maxArgvSize {
			return result, true
		}

		total += len(value)
		result = append(result, value)
	}

	return result, cut
}

func capCmdline(argv []string, truncated *bool) string {
	cmdline, cut := capString(shellJoin(argv), maxArgvSize)
	if cut {
		*truncated = true
	}

	return cmdline
}
