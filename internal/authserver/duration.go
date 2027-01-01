package authserver

import (
	"fmt"
	"slices"
	"strconv"
	"time"
)

const (
	minGrantTTL = 5 * time.Minute
	maxGrantTTL = 30 * 24 * time.Hour
)

// usualDurations are the choices on the consent page, up to the configured limit.
var usualDurations = []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 8 * time.Hour,
	24 * time.Hour, 7 * 24 * time.Hour, maxGrantTTL}

// longestGrant is the longest that a user may let an agent act.
func (c *Config) longestGrant() time.Duration {
	if c.MaxGrantMinutes == 0 {
		return grantTTL
	}
	return time.Duration(c.MaxGrantMinutes) * time.Minute
}

// durations lists what the user can choose from, shortest first. The configured
// limit is always one of them.
func (c *Config) durations() []time.Duration {
	longest := c.longestGrant()
	shorter := slices.DeleteFunc(slices.Clone(usualDurations), func(d time.Duration) bool { return d >= longest })
	return append(shorter, longest)
}

// usualDuration applies unless the user chooses another.
func (c *Config) usualDuration() time.Duration { return min(grantTTL, c.longestGrant()) }

// chosenDuration reads the user's choice from the consent form. It accepts only
// what the page offered.
func (c *Config) chosenDuration(minutes string) (time.Duration, bool) {
	if minutes == "" {
		return c.usualDuration(), true
	}
	n, err := strconv.Atoi(minutes)
	d := time.Duration(n) * time.Minute
	return d, err == nil && slices.Contains(c.durations(), d)
}

type durationView struct {
	Minutes int
	Text    string
	Usual   bool
}

func (c *Config) durationViews() []durationView {
	var out []durationView
	for _, d := range c.durations() {
		out = append(out, durationView{int(d / time.Minute), durationText(d), d == c.usualDuration()})
	}
	return out
}

// durationText names a duration in the largest unit that fits it exactly.
func durationText(d time.Duration) string {
	n, unit := d/time.Minute, "minute"
	switch {
	case d%(24*time.Hour) == 0:
		n, unit = d/(24*time.Hour), "day"
	case d%time.Hour == 0:
		n, unit = d/time.Hour, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// endText says when something ends. It names the day unless that is obvious.
func endText(end, now time.Time) string {
	if end.Sub(now) < 12*time.Hour {
		return end.UTC().Format("at 15:04 UTC")
	}
	return end.UTC().Format("on 2 January 2006 at 15:04 UTC")
}
