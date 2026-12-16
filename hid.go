package main

import (
	"regexp"
	"strconv"
)

// Kernel IOHIDFamily messages that bracket a user-space HID client's use of a
// device:
//
//	AppleUserUSBHostHIDDevice:0x100433085 open by IOHIDLibUserClient:0x100444de5 (0x0)
//	IOHIDLibUserClient:0x100444de5 startQueue
//	IOHIDLibUserClient:0x100444de5 stopQueue
//	AppleUserUSBHostHIDDevice:0x100433085 close by IOHIDLibUserClient:0x100444de5 (0x0)
//
// The device value is the IORegistry entry ID. Clients often close without
// logging stopQueue, so close is the reliable end of a request.

type hidEventKind int

const (
	hidOpen hidEventKind = iota + 1
	hidClose
	hidStartQueue
	hidStopQueue
)

type hidEvent struct {
	kind   hidEventKind
	device uint64 // set for open and close only
	client string
}

var (
	openCloseRe = regexp.MustCompile(`^AppleUserUSBHostHIDDevice:0x([0-9a-f]+) (open|close) by IOHIDLibUserClient:(0x[0-9a-f]+) \(0x[0-9a-f]+\)$`)
	queueRe     = regexp.MustCompile(`^IOHIDLibUserClient:(0x[0-9a-f]+) (startQueue|stopQueue)$`)
)

func parseHIDMessage(msg string) (hidEvent, bool) {
	if m := openCloseRe.FindStringSubmatch(msg); m != nil {
		dev, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			return hidEvent{}, false
		}
		kind := hidOpen
		if m[2] == "close" {
			kind = hidClose
		}
		return hidEvent{kind: kind, device: dev, client: m[3]}, true
	}
	if m := queueRe.FindStringSubmatch(msg); m != nil {
		kind := hidStartQueue
		if m[2] == "stopQueue" {
			kind = hidStopQueue
		}
		return hidEvent{kind: kind, client: m[1]}, true
	}
	return hidEvent{}, false
}

// fidoDeviceFunc reports whether a registry entry ID is a YubiKey FIDO HID
// interface. An error means the lookup failed, not that the answer is no.
type fidoDeviceFunc func(entryID uint64) (bool, error)

// fido2Tracker follows HID clients of YubiKey FIDO interfaces and reports
// whether any of them has a running input queue, i.e. is waiting on the key.
type fido2Tracker struct {
	isFIDO  fidoDeviceFunc
	devices map[uint64]bool     // lookup cache; registry IDs aren't reused within a boot
	clients map[string]struct{} // clients of a FIDO interface
	queued  map[string]struct{} // those with a started queue
	logf    func(format string, args ...any)
}

func newFIDO2Tracker(isFIDO fidoDeviceFunc, logf func(string, ...any)) *fido2Tracker {
	return &fido2Tracker{
		isFIDO:  isFIDO,
		devices: make(map[uint64]bool),
		clients: make(map[string]struct{}),
		queued:  make(map[string]struct{}),
		logf:    logf,
	}
}

func (t *fido2Tracker) handle(ev hidEvent) {
	switch ev.kind {
	case hidOpen:
		if t.deviceIsFIDO(ev.device) {
			t.clients[ev.client] = struct{}{}
		}
	case hidStartQueue:
		if _, ok := t.clients[ev.client]; ok {
			t.queued[ev.client] = struct{}{}
		}
	case hidStopQueue:
		delete(t.queued, ev.client)
	case hidClose:
		delete(t.queued, ev.client)
		delete(t.clients, ev.client)
	}
}

func (t *fido2Tracker) deviceIsFIDO(id uint64) bool {
	if v, ok := t.devices[id]; ok {
		return v
	}
	v, err := t.isFIDO(id)
	if err != nil {
		if t.logf != nil {
			t.logf("lookup of HID device 0x%x: %v", id, err)
		}
		return false
	}
	t.devices[id] = v
	return v
}

func (t *fido2Tracker) needed() bool {
	return len(t.queued) > 0
}
