package clock_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/istr/strike/internal/clock"
)

// TestReproducible pins the bound of the reproducible clock: a source date
// from 0 to the last second of RFC 3339 is that second in UTC, and every
// other one is an error -- no value outside the range becomes a time
// (ADR-059 D7). The grammar of SOURCE_DATE_EPOCH is internal/config's.
func TestReproducible(t *testing.T) {
	tests := []struct {
		name       string
		sourceDate int64
		wantErr    bool
	}{
		{name: "zero", sourceDate: 0},
		{name: "seconds", sourceDate: 1700000000},
		{name: "last second of RFC 3339", sourceDate: 253402300799},
		{name: "first second past RFC 3339", sourceDate: 253402300800, wantErr: true},
		{name: "negative", sourceDate: -1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := clock.Reproducible(tt.sourceDate)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "253402300799") {
					t.Fatalf("Reproducible(%d) = %v, %v, want an error naming the bound", tt.sourceDate, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Reproducible(%d): %v", tt.sourceDate, err)
			}
			if want := time.Unix(tt.sourceDate, 0); !got.Equal(want) {
				t.Errorf("Reproducible(%d) = %v, want %v", tt.sourceDate, got, want)
			}
			if got.Location() != time.UTC {
				t.Errorf("Reproducible(%d) location = %v, want UTC", tt.sourceDate, got.Location())
			}
		})
	}
}

func TestWallIsMonotonicWithinTest(t *testing.T) {
	a := clock.Wall()
	b := clock.Wall()
	if b.Before(a) {
		t.Errorf("Wall() went backwards: a=%v b=%v", a, b)
	}
}

func TestSinceReturnsPositiveDuration(t *testing.T) {
	start := clock.Wall().Add(-clock.Hour)
	if d := clock.Since(start); d < clock.Hour {
		t.Errorf("Since(an hour ago) = %v, want at least 1h", d)
	}
}

// TestWait pins both ends of the one wait: a duration that elapses returns
// nil, and a done context returns its error without sitting the duration
// out. No case waits: the elapsing case waits zero, and the done case is
// canceled before the call.
func TestWait(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		ctx  context.Context
		want error
		name string
		d    clock.Duration
	}{
		{name: "elapsed", ctx: context.Background(), d: 0, want: nil},
		{name: "context done", ctx: canceled, d: clock.Hour, want: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := clock.Wait(tt.ctx, tt.d); !errors.Is(err, tt.want) {
				t.Errorf("Wait() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseDurationRoundTrips(t *testing.T) {
	d, err := clock.ParseDuration("1h30m")
	if err != nil {
		t.Fatalf("ParseDuration: %v", err)
	}
	if d != 90*clock.Minute {
		t.Errorf("ParseDuration(\"1h30m\") = %v, want 90m", d)
	}
}

func TestParseDurationRejectsGarbage(t *testing.T) {
	_, err := clock.ParseDuration("not-a-duration")
	if err == nil {
		t.Error("ParseDuration on garbage input: expected error, got nil")
	}
}

func TestUnixMatchesTimeUnix(t *testing.T) {
	got := clock.Unix(1700000000, 0)
	want := time.Unix(1700000000, 0)
	if !got.Equal(want) {
		t.Errorf("clock.Unix disagrees with time.Unix: got=%v want=%v", got, want)
	}
}
