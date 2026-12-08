package cmd

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// parseTimeFlag reads a time flag such as --since or --until: a duration counted back from now
// (24h, 90m, or whole days as 7d), a date YYYY-MM-DD at local midnight, or an RFC3339 timestamp.
// Empty is the zero time, meaning no bound. A bad value is an error naming the flag and the forms
// it takes.
func parseTimeFlag(name, value string, now time.Time) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	if duration, err := time.ParseDuration(value); err == nil {
		if duration < 0 {
			return time.Time{}, invalidTimeFlag(name, value)
		}
		return now.Add(-duration), nil
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 64)
		if err == nil && days >= 0 && days <= int64(math.MaxInt64)/int64(24*time.Hour) {
			return now.Add(-time.Duration(days) * 24 * time.Hour), nil
		}
	}
	if parsed, err := time.ParseInLocation("2006-01-02", value, time.Local); err == nil {
		return parsed, nil
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed, nil
	}
	return time.Time{}, invalidTimeFlag(name, value)
}

func invalidTimeFlag(name, value string) error {
	return fmt.Errorf("invalid %s %q: use a duration such as 24h or 7d, a date YYYY-MM-DD, or RFC3339", name, value)
}
