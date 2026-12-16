package main

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>

static int32_t intProp(io_service_t svc, CFStringRef key) {
	int32_t v = -1;
	CFTypeRef p = IORegistryEntryCreateCFProperty(svc, key, kCFAllocatorDefault, 0);
	if (p == NULL) {
		return -1;
	}
	if (CFGetTypeID(p) == CFNumberGetTypeID()) {
		CFNumberGetValue((CFNumberRef)p, kCFNumberSInt32Type, &v);
	}
	CFRelease(p);
	return v;
}

// Returns 0 and fills vendor and usagePage (-1 if absent), or -1 if no
// registry entry has that ID.
static int hidProps(uint64_t entryID, int32_t *vendor, int32_t *usagePage) {
	CFMutableDictionaryRef match = IORegistryEntryIDMatching(entryID);
	if (match == NULL) {
		return -1;
	}
	// IOServiceGetMatchingService consumes match.
	io_service_t svc = IOServiceGetMatchingService(MACH_PORT_NULL, match);
	if (svc == IO_OBJECT_NULL) {
		return -1;
	}
	*vendor = intProp(svc, CFSTR("VendorID"));
	*usagePage = intProp(svc, CFSTR("PrimaryUsagePage"));
	IOObjectRelease(svc);
	return 0;
}
*/
import "C"

import "fmt"

const (
	yubicoVendorID   = 0x1050
	fidoHIDUsagePage = 0xF1D0
)

func ioregIsYubiKeyFIDO(entryID uint64) (bool, error) {
	var vendor, usagePage C.int32_t
	if C.hidProps(C.uint64_t(entryID), &vendor, &usagePage) != 0 {
		return false, fmt.Errorf("no registry entry")
	}
	return vendor == yubicoVendorID && usagePage == fidoHIDUsagePage, nil
}
