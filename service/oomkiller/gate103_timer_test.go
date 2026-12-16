package oomkiller

import (
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Only pure state and scheduling (hour-long timers stopped before firing).
// No real system pressure, ReleaseMemory, runtime limit or network reset.
func TestGate103ResetDue(t *testing.T) {
	for _, mode := range []policyMode{policyModeMemoryLimit, policyModeNetworkExtension} {
		a := &adaptiveTimer{timerConfig: timerConfig{memoryLimit: 100, safetyMargin: 5, policyMode: mode}, limitThresholds: computeLimitThresholds(100, 5)}
		if !a.resetDue(memorySample{usage: 96}) {
			t.Fatal("first reset suppressed")
		}
		a.hasReset = true
		a.bestSinceReset = memorySample{usage: 96}
		for _, x := range []struct {
			usage uint64
			due   bool
		}{{96, false}, {100, false}, {101, true}, {102, true}} {
			if a.resetDue(memorySample{usage: x.usage}) != x.due {
				t.Fatalf("mode=%v usage=%d", mode, x.usage)
			}
		}
		// poll updates minimum before resetDue; recovery then renewed growth can retrigger.
		a.bestSinceReset.usage = 85
		if !a.resetDue(memorySample{usage: 95}) {
			t.Fatal("recovered then regrown pressure lost")
		}
	}
	a := &adaptiveTimer{timerConfig: timerConfig{policyMode: policyModeAvailable, safetyMargin: 5, hasSafetyMargin: true}, timerState: timerState{hasReset: true, bestSinceReset: memorySample{available: 9}}}
	if a.resetDue(memorySample{available: 5}) || !a.resetDue(memorySample{available: 4}) {
		t.Fatal("available delta boundary")
	}
	a.bestSinceReset.available = 20
	if !a.resetDue(memorySample{available: 5}) {
		t.Fatal("available recovery missing")
	}
	a.policyMode = policyModeNone
	if a.resetDue(memorySample{}) {
		t.Fatal("no-policy reset")
	}
}
func TestGate103TimerThresholds(t *testing.T) {
	for _, x := range []struct {
		usage uint64
		state pressureState
	}{{89, pressureStateNormal}, {90, pressureStateArmed}, {94, pressureStateArmed}, {95, pressureStateTriggered}, {100, pressureStateTriggered}} {
		a := &adaptiveTimer{timerConfig: timerConfig{policyMode: policyModeMemoryLimit}, limitThresholds: computeLimitThresholds(100, 5)}
		if a.nextState(memorySample{usage: x.usage}) != x.state {
			t.Fatalf("usage %d", x.usage)
		}
	}
	if v := computeLimitThresholds(3, 5); v.trigger != 0 || v.armed != 0 || v.resume != 0 {
		t.Fatalf("small limit underflow: %+v", v)
	}
	a := &adaptiveTimer{timerConfig: timerConfig{policyMode: policyModeAvailable}}
	if a.nextState(memorySample{}) != pressureStateNormal {
		t.Fatal("unknown available")
	}
	cfg, e := buildTimerConfig(option.OOMKillerServiceOptions{}, 100, policyModeMemoryLimit, false)
	if e != nil || cfg.minInterval != 100*time.Millisecond || cfg.maxInterval != 10*time.Second {
		t.Fatalf("config %+v %v", cfg, e)
	}
	for _, state := range []pressureState{pressureStateNormal, pressureStateArmed, pressureStateTriggered} {
		a.timerConfig = timerConfig{minInterval: time.Millisecond, maxInterval: time.Second}
		a.state = state
		a.currentInterval = 0
		want := time.Millisecond
		if state == pressureStateNormal {
			want = time.Second
		}
		if a.intervalForState() != want {
			t.Fatal("interval policy")
		}
	}
	if pressureStateNormal.memoryPressure() != tun.MemoryPressureNone || pressureStateArmed.memoryPressure() != tun.MemoryPressureWarning || pressureStateTriggered.memoryPressure() != tun.MemoryPressureCritical {
		t.Fatal("pressure mapping")
	}
}
func TestGate103TimerCarryAndStop(t *testing.T) {
	var pressure atomic.Uint32
	a := newAdaptiveTimer(log.NewNOPFactory().Logger(), nil, nil, nil, nil, &pressure, timerConfig{minInterval: time.Hour, maxInterval: 2 * time.Hour})
	carry := timerState{hasReset: true, bestSinceReset: memorySample{usage: 123, available: 456}, state: pressureStateArmed, currentInterval: time.Hour}
	a.start(&carry)
	s := a.stop()
	if s != carry {
		t.Fatalf("carry changed %+v", s)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				a.start(nil)
				a.stop()
			}
		}()
	}
	wg.Wait()
	a.stop()
	if a.timer != nil {
		t.Fatal("timer survives stop")
	}
}
