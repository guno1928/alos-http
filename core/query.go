//go:build linux && amd64

package core

func urlDecode(s string) string {
	needsDecode := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' || s[i] == '+' {
			needsDecode = true
			break
		}
	}
	if !needsDecode {
		return s
	}

	buf := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			buf = append(buf, ' ')
		case '%':
			if i+2 < len(s) && hexValid[s[i+1]] && hexValid[s[i+2]] {
				buf = append(buf, hexLookup[s[i+1]]<<4|hexLookup[s[i+2]])
				i += 2
			} else {
				buf = append(buf, '%')
			}
		default:
			buf = append(buf, s[i])
		}
	}
	return string(buf)
}

const maxQueryParams = 1000

func parseQueryString(query string) map[string][]string {
	m := make(map[string][]string)
	count := 0
	for len(query) > 0 {
		var pair string
		idx := indexByte(query, '&')
		if idx >= 0 {
			pair = query[:idx]
			query = query[idx+1:]
		} else {
			pair = query
			query = ""
		}
		if pair == "" {
			continue
		}
		if count >= maxQueryParams {
			break
		}
		count++
		var key, val string
		eq := indexByte(pair, '=')
		if eq >= 0 {
			key = urlDecode(pair[:eq])
			val = urlDecode(pair[eq+1:])
		} else {
			key = urlDecode(pair)
		}
		m[key] = append(m[key], val)
	}
	return m
}

const queryScanMaxLen = 4096

func queryKeyMatches(raw, key string) bool {
	matched := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '+':
			c = ' '
		case c == '%' && i+2 < len(raw) && hexValid[raw[i+1]] && hexValid[raw[i+2]]:
			c = hexLookup[raw[i+1]]<<4 | hexLookup[raw[i+2]]
			i += 2
		}
		if matched == len(key) || key[matched] != c {
			return false
		}
		matched++
	}
	return matched == len(key)
}

func firstQueryValue(query, key string) string {
	for count := 0; len(query) > 0 && count < maxQueryParams; {
		pair := query
		if end := indexByte(query, '&'); end >= 0 {
			pair, query = query[:end], query[end+1:]
		} else {
			query = ""
		}
		if pair == "" {
			continue
		}
		count++
		name, value := pair, ""
		if eq := indexByte(pair, '='); eq >= 0 {
			name, value = pair[:eq], pair[eq+1:]
		}
		if queryKeyMatches(name, key) {
			return urlDecode(value)
		}
	}
	return ""
}
