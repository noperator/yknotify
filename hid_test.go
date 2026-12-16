package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// Registry entry IDs in testdata: two YubiKey FIDO interfaces and a Shure
// MV7+ microphone that Zoom opens for its buttons.
const (
	yubiKeyA = 0x100433040
	yubiKeyB = 0x100433085
	shureMic = 0x100272eab
)

func fakeLookup(calls map[uint64]int) fidoDeviceFunc {
	return func(id uint64) (bool, error) {
		calls[id]++
		switch id {
		case yubiKeyA, yubiKeyB:
			return true, nil
		case shureMic:
			return false, nil
		}
		return false, errors.New("no registry entry")
	}
}

type step struct {
	msg    string
	needed bool
}

// replay feeds a testdata file through the same filter and parser as
// streamLogs and returns fido2Needed after each HID event.
func replay(t *testing.T, tr *fido2Tracker, name string) []step {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var steps []step
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e LogEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if e.ProcessImagePath != "/kernel" || !strings.HasSuffix(e.SenderImagePath, "IOHIDFamily") {
			continue
		}
		if ev, ok := parseHIDMessage(e.EventMessage); ok {
			tr.handle(ev)
			steps = append(steps, step{e.EventMessage, tr.needed()})
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestParseHIDMessage(t *testing.T) {
	tests := []struct {
		msg  string
		want hidEvent
		ok   bool
	}{
		{"AppleUserUSBHostHIDDevice:0x100433085 open by IOHIDLibUserClient:0x100444de5 (0x0)",
			hidEvent{hidOpen, 0x100433085, "0x100444de5"}, true},
		{"AppleUserUSBHostHIDDevice:0x100000c81 open by IOHIDLibUserClient:0x10016f869 (0x1)",
			hidEvent{hidOpen, 0x100000c81, "0x10016f869"}, true},
		{"AppleUserUSBHostHIDDevice:0x100433085 close by IOHIDLibUserClient:0x100444de5 (0x0)",
			hidEvent{hidClose, 0x100433085, "0x100444de5"}, true},
		{"IOHIDLibUserClient:0x100444de5 startQueue", hidEvent{hidStartQueue, 0, "0x100444de5"}, true},
		{"IOHIDLibUserClient:0x100444de5 stopQueue", hidEvent{hidStopQueue, 0, "0x100444de5"}, true},
		{"IOHIDLibUserClient:0x100444de5 open", hidEvent{}, false},
		{"IOHIDLibUserClient:0x100444de5 stop", hidEvent{}, false},
		{"IOHIDLibUserClient:0x100444de5 close (set reports:2(err:0), get reports:0(err:0))", hidEvent{}, false},
		{"IOHIDLibUserClient:0x100444de5 setStateForQueues: 0x0", hidEvent{}, false},
		{"AppleUserUSBHostHIDDevice:0x100272eab Multiple opens from client 0x100444cc1", hidEvent{}, false},
		{"AppleUserUSBHostHIDDevice:0x100433085 new user client", hidEvent{}, false},
	}
	for _, tt := range tests {
		got, ok := parseHIDMessage(tt.msg)
		if ok != tt.ok || got != tt.want {
			t.Errorf("parseHIDMessage(%q) = %+v, %v; want %+v, %v", tt.msg, got, ok, tt.want, tt.ok)
		}
	}
}

// Zoom quitting and relaunching opens the mic and starts its queue, and its
// old client closes without a stopQueue. None of it is a FIDO2 request.
func TestZoomHeadsetIgnored(t *testing.T) {
	calls := map[uint64]int{}
	tr := newFIDO2Tracker(fakeLookup(calls), nil)
	steps := replay(t, tr, "zoom-restart.ndjson")

	starts := 0
	for _, s := range steps {
		if strings.HasSuffix(s.msg, "startQueue") {
			starts++
		}
		if s.needed {
			t.Errorf("fido2Needed after %q", s.msg)
		}
	}
	if starts == 0 {
		t.Fatal("fixture has no startQueue lines")
	}
	if calls[shureMic] != 1 {
		t.Errorf("mic looked up %d times, want 1 (cached)", calls[shureMic])
	}
}

// Two pending requests, one per key, each held until the process exits.
// Neither client logs stopQueue; close must end the request.
func TestFIDO2PendingUntilClose(t *testing.T) {
	tr := newFIDO2Tracker(fakeLookup(map[uint64]int{}), nil)
	steps := replay(t, tr, "fido2-pending.ndjson")

	sawNeeded := false
	for _, s := range steps {
		if strings.HasSuffix(s.msg, "startQueue") && !s.needed {
			t.Errorf("not needed after %q", s.msg)
		}
		sawNeeded = sawNeeded || s.needed
	}
	if !sawNeeded {
		t.Fatal("never needed")
	}
	if tr.needed() || len(tr.clients) != 0 {
		t.Errorf("after closes: needed=%v clients=%v", tr.needed(), tr.clients)
	}
}

// CTAP getInfo opens the FIDO interface briefly; state must not outlive it.
func TestFIDO2GetInfoClears(t *testing.T) {
	tr := newFIDO2Tracker(fakeLookup(map[uint64]int{}), nil)
	replay(t, tr, "fido2-getinfo.ndjson")
	if tr.needed() || len(tr.clients) != 0 {
		t.Errorf("after close: needed=%v clients=%v", tr.needed(), tr.clients)
	}
}

// A headset queue running alongside a FIDO request must not keep the alert
// alive once the FIDO client closes.
func TestFIDO2WithHeadsetRunning(t *testing.T) {
	tr := newFIDO2Tracker(fakeLookup(map[uint64]int{}), nil)
	for _, m := range []string{
		"AppleUserUSBHostHIDDevice:0x100272eab open by IOHIDLibUserClient:0x100444cc1 (0x0)",
		"IOHIDLibUserClient:0x100444cc1 startQueue",
		"AppleUserUSBHostHIDDevice:0x100433085 open by IOHIDLibUserClient:0x100444de5 (0x0)",
		"IOHIDLibUserClient:0x100444de5 startQueue",
	} {
		ev, _ := parseHIDMessage(m)
		tr.handle(ev)
	}
	if !tr.needed() {
		t.Fatal("FIDO2 request not seen")
	}
	ev, _ := parseHIDMessage("AppleUserUSBHostHIDDevice:0x100433085 close by IOHIDLibUserClient:0x100444de5 (0x0)")
	tr.handle(ev)
	if tr.needed() {
		t.Error("still needed after FIDO client closed")
	}
}

func TestStopQueueClears(t *testing.T) {
	tr := newFIDO2Tracker(fakeLookup(map[uint64]int{}), nil)
	for _, m := range []string{
		"AppleUserUSBHostHIDDevice:0x100433040 open by IOHIDLibUserClient:0x1 (0x0)",
		"IOHIDLibUserClient:0x1 startQueue",
		"IOHIDLibUserClient:0x1 stopQueue",
	} {
		ev, _ := parseHIDMessage(m)
		tr.handle(ev)
	}
	if tr.needed() {
		t.Error("needed after stopQueue")
	}
}

// A failed lookup is not cached, so a later open of the same device retries.
func TestLookupErrorNotCached(t *testing.T) {
	calls := map[uint64]int{}
	var logged int
	tr := newFIDO2Tracker(fakeLookup(calls), func(string, ...any) { logged++ })
	for i := 0; i < 2; i++ {
		ev, _ := parseHIDMessage("AppleUserUSBHostHIDDevice:0xdead open by IOHIDLibUserClient:0x2 (0x0)")
		tr.handle(ev)
	}
	if calls[0xdead] != 2 || logged != 2 || len(tr.clients) != 0 {
		t.Errorf("calls=%d logged=%d clients=%v", calls[0xdead], logged, tr.clients)
	}
}
